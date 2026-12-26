"""WJMAX PvP experimental WebSocket server for Render.
GitHub private repository profile storage is opt-in and fail-closed.
No plaintext passwords, no API credentials sent to clients.
"""
import asyncio, base64, hashlib, hmac, json, os, re, secrets, time
from aiohttp import web, ClientSession

ROOMS = {}
MAX_CLIENTS = 8
VERSION = '0.22.7'  # Retained wire version for existing deployed clients; song sync adds optional fields
BUILD_VERSION = '0.18.4'
PROFILES_VERSION = 1
TEAMS_VERSION = 4
JUDGES_VERSION = 1
HANDICAPS_VERSION = 1
DEFAULT_FFA_JUDGE = 0
DEFAULT_TEAM_JUDGE = 1
BOT_MIN_SCORE = 950_000
BOT_MAX_SCORE = 1_000_000
START_DELAY_MS = 3000
MAX_CHART_NOTES = 50_000
# Each WebSocket message carries at most 100 chart-level signatures, allowing the
# entire matching native catalogue to be uploaded without a 240-chart truncation.
VERSUS_POOL_LIMIT = 100
VERSUS_MAX_UPLOAD = 12000
VERSUS_MAX_PARTS = (VERSUS_MAX_UPLOAD + VERSUS_POOL_LIMIT - 1) // VERSUS_POOL_LIMIT
VERSUS_MIN_LEVEL, VERSUS_MAX_LEVEL = 1, 50
JUDGE_NAMES = ('NORMAL', 'PLUS', 'EXPERT', 'MASTER', 'NIGHTMARE')
VERSUS_CANDIDATES = 5
GITHUB_REPO = os.getenv('PVP_ACCOUNTS_REPO', '').strip()  # owner/private-repo
GITHUB_TOKEN = os.getenv('PVP_GITHUB_TOKEN', '').strip()
GITHUB_PATH = os.getenv('PVP_ACCOUNTS_PATH', 'accounts.json').strip()
AUTH_ON = bool(GITHUB_REPO and GITHUB_TOKEN)
account_lock = asyncio.Lock()
active_names = {}

async def send(ws, obj):
    if not ws.closed:
        await ws.send_json(obj)

async def broadcast(room, *packets):
    # Keep snapshots and their follow-up signals in order across player connections.
    async with room['broadcast_lock']:
        for packet in packets:
            await asyncio.gather(*(send(w, packet) for w in room['members']), return_exceptions=True)

def safe_name(name):
    return isinstance(name, str) and 3 <= len(name) <= 20 and bool(re.fullmatch(r'[\w가-힣]+', name, re.UNICODE))

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 260000)
    return {'salt': base64.b64encode(salt).decode(), 'hash': base64.b64encode(digest).decode(), 'iterations': 260000}

def verify_password(password, record):
    try:
        expected = base64.b64decode(record['hash'])
        got = hashlib.pbkdf2_hmac('sha256', password.encode(), base64.b64decode(record['salt']), int(record['iterations']))
        return hmac.compare_digest(expected, got)
    except (ValueError, KeyError, TypeError):
        return False

async def github_document():
    url = f'https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_PATH}'
    headers = {'Authorization': f'Bearer {GITHUB_TOKEN}', 'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
    async with ClientSession(headers=headers, timeout=__import__('aiohttp').ClientTimeout(total=12)) as session:
        async with session.get(url) as resp:
            if resp.status == 404:
                # Don't treat access-denied or wrong repositories as an empty database.
                async with session.get(f'https://api.github.com/repos/{GITHUB_REPO}') as probe:
                    if probe.status != 200 or not (await probe.json()).get('private'):
                        raise RuntimeError('Private profile repository unavailable')
                return {}, None
            if resp.status != 200: raise RuntimeError(f'GitHub read failed: HTTP {resp.status}')
            data = await resp.json()
            decoded = base64.b64decode(data['content']).decode('utf-8')
            accounts = json.loads(decoded)
            if not isinstance(accounts, dict): raise RuntimeError('Malformed accounts document')
            return accounts, data['sha']

async def github_save(accounts, sha):
    url = f'https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_PATH}'
    headers = {'Authorization': f'Bearer {GITHUB_TOKEN}', 'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
    payload = {'message': 'Add WJMAX PvP profile', 'content': base64.b64encode(json.dumps(accounts, ensure_ascii=False).encode()).decode()}
    if sha: payload['sha'] = sha
    async with ClientSession(headers=headers, timeout=__import__('aiohttp').ClientTimeout(total=12)) as session:
        async with session.put(url, json=payload) as resp:
            if resp.status not in (200, 201): raise RuntimeError(f'GitHub write failed: HTTP {resp.status}')

async def authenticate(name, password, create):
    if not AUTH_ON: return False, 'Account storage not configured on Render'
    if not safe_name(name): return False, 'Nickname must be 3-20 letters/digits/underscore'
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        return False, 'Password must be 8-128 characters'
    key = name.casefold()
    async with account_lock:
        accounts, sha = await github_document()
        if create:
            if key in accounts: return False, 'Nickname already exists'
            accounts[key] = dict(nickname=name, **hash_password(password), created=int(time.time()))
            await github_save(accounts, sha)
            return True, 'Account created'
        if key not in accounts or not verify_password(password, accounts[key]): return False, 'Invalid nickname or password'
        return True, 'Logged in'

# Persistent, revocable per-device sessions. Only SHA-256 token hashes are stored in GitHub.
# A random bearer secret is returned ONCE to the requesting client and must be DPAPI protected locally.
def session_hash(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()

async def issue_session(name):
    token = secrets.token_urlsafe(48)
    key = name.casefold()
    async with account_lock:
        accounts, sha = await github_document()
        if key not in accounts: raise RuntimeError('Account missing')
        entry = accounts[key]
        sessions = entry.get('sessions', [])
        if not isinstance(sessions, list): sessions = []
        # Limit each account to ten active devices without storing any bearer token.
        entry['sessions'] = (sessions[-9:] + [session_hash(token)])
        await github_save(accounts, sha)
    return token

async def resume_session(token):
    if not AUTH_ON or not isinstance(token, str) or len(token) < 40 or len(token) > 256:
        return None
    digest = session_hash(token)
    async with account_lock:
        accounts, _ = await github_document()
        for entry in accounts.values():
            if any(isinstance(item,str) and hmac.compare_digest(digest,item) for item in entry.get('sessions', [])):
                return entry['nickname']
    return None

async def revoke_session(name, token):
    if not name or not token: return
    async with account_lock:
        accounts, sha = await github_document()
        entry = accounts.get(name.casefold())
        if not entry: return
        digest=session_hash(token)
        before = entry.get('sessions', [])
        entry['sessions']=[x for x in before if not hmac.compare_digest(x,digest)]
        if len(entry['sessions'])!=len(before): await github_save(accounts, sha)

def ranking_key(player):
    return -player['score'], -player['accuracy'], player['miss']

def chart_clock(players):
    clocks = [(p['notes_passed'], p['notes_total']) for p in players if p['notes_total']]
    return max(clocks, key=lambda pair: pair[0] / pair[1], default=(0, 0))

def teams_balanced(players):
    return len(players) >= 2 and 2 * sum(p['team'] == 0 for p in players) == len(players)

def team_standings(players):
    rows = [dict(team=team, players=0, score=0) for team in (0, 1)]
    for player in players:
        row = rows[player['team']]
        row['players'] += 1
        row['score'] += player['score']
    for row in rows:
        row['average_score'] = row['score'] / row['players'] if row['players'] else 0
    return rows

def valid_judge(judge):
    return type(judge) is int and 0 <= judge < len(JUDGE_NAMES)

def supports_team_judges(packet):
    return (packet.get('teams_version') == TEAMS_VERSION and
            packet.get('judges_version') == JUDGES_VERSION and
            packet.get('handicaps_version') == HANDICAPS_VERSION)

def effective_judge(room, player):
    if player['bot']:
        return None
    override = player.get('handicap_judge')
    if override is not None:
        return override
    if room['mode'] == 'teams':
        return room.get('team_judge', DEFAULT_TEAM_JUDGE)
    if room['mode'] == 'versus':
        if room['versus_stage'] in ('round', 'complete'):
            return room['versus_judges'][room['versus_index']]
        return None
    return player.get('judge')

def clean_song_title(value):
    return ''.join(c for c in value if c.isprintable()).strip()[:120] if isinstance(value, str) else ''

def clean_icon(value):
    # Only identifiers from the shipped ItemBundle. Never accept URLs or images.
    if isinstance(value, str) and re.fullmatch(r'ITIC[0-9]{4}', value) and 1 <= int(value[4:]) <= 47:
        return value
    return ''

def room_state(r):
    fields = ('slot', 'nickname', 'score', 'accuracy', 'accuracy_known', 'accuracy_estimated',
              'miss', 'max_combo', 'ready', 'prepared', 'finished', 'team', 'bot')
    def player_row(player):
        row = dict({key: player[key] for key in fields}, judge=player.get('judge'),
                    handicap_capable=player.get('handicap_capable', False), handicap_judge=player.get('handicap_judge'),
                    effective_judge=effective_judge(r, player))
        if not player['bot'] and r['phase'] == 'lobby':
            row.update(icon_id=player.get('icon_id', ''), placement_tier=player.get('placement_tier', -1))
        return row
    players = [player_row(p) for p in r['players']]
    result_players = r.get('team_finished_players')
    ranking = sorted(players if result_players is None else
                     [player_row(p) for p in result_players], key=ranking_key)
    previous_key = None
    rank = 0
    for index, player in enumerate(ranking, 1):
        key = ranking_key(player)
        if key != previous_key:
            rank = index
            previous_key = key
        player['rank'] = rank
    # Winner is resolved only after every remaining participant has finished.
    # A tied top score does not arbitrarily award one winner.
    winner = ''
    winner_score = 0
    team_scores = team_standings(ranking) if r['mode'] == 'teams' else None
    team_winner = None
    if r['phase'] == 'finished' and team_scores is not None:
        a, b = team_scores
        # Compare the exact fractions before producing the display score.
        scaled_a = a['score'] * b['players']
        scaled_b = b['score'] * a['players']
        team_winner = -1 if scaled_a == scaled_b else (0 if scaled_a > scaled_b else 1)
        winner = ('A팀', 'B팀')[team_winner] if team_winner >= 0 else 'TIE'
        winner_score = (a if team_winner != 1 else b)['average_score']
    elif r['phase'] == 'finished' and ranking:
        best = ranking[0]
        winner_score = best['score']
        winner = 'TIE' if len(ranking) > 1 and ranking[1]['rank'] == 1 else best['nickname']
    passed, total = chart_clock(r['players'])
    state = dict(op='state', version=VERSION, judges_version=JUDGES_VERSION, handicaps_version=HANDICAPS_VERSION,
                 code=r['code'], phase=r['phase'], song=r['song'], song_title=r.get('song_title', ''), revision=r['revision'],
                 notes_passed=passed, notes_total=total,
                 winner=winner, winner_score=winner_score,
                 players=len(players), max_players=r['max_players'], spectators=len(r['spectators']),
                 entries=players, ranking=ranking, mode=r['mode'], public=r['public'], bot_count=sum(p['bot'] for p in players),
                 score1=players[0]['score'] if players else 0,score2=players[1]['score'] if len(players)>1 else 0,
                 ready1=int(players[0]['ready']) if players else 0,ready2=int(players[1]['ready']) if len(players)>1 else 0,
                 prepared1=int(players[0]['prepared']) if players else 0,prepared2=int(players[1]['prepared']) if len(players)>1 else 0)
    if team_scores is not None:
        state.update(teams_version=TEAMS_VERSION, team_scores=team_scores, team_winner=team_winner,
                     teams_balanced=teams_balanced(players), team_judge=r.get('team_judge', DEFAULT_TEAM_JUDGE))
    if r['mode'] == 'versus':
        state.update(versus_stage=r['versus_stage'], versus_candidates=list(r['versus_candidates']),
                     versus_tracks=list(r['versus_tracks']), versus_ban1=r['versus_bans'].get(0, -1),
                     versus_ban2=r['versus_bans'].get(1, -1), versus_ban_turn=r['versus_ban_turn'],
                     versus_index=r['versus_index'], versus_wins1=r['versus_wins'].get(0, 0),
                     versus_wins2=r['versus_wins'].get(1, 0), versus_winner=r['versus_winner'],
                     versus_pool_received=sum(bool(v) for v in r['versus_pools'].values()),
                     versus_history=list(r['versus_history']),
                     versus_level_min=r['versus_level_min'], versus_level_max=r['versus_level_max'],
                     versus_judges=list(r['versus_judges']),
                     versus_category=r['versus_category'], versus_key_filter=r['versus_key_filter'],
                     versus_pick_mode=r['versus_pick_mode'], versus_custom=list(r['versus_custom']))
    state.update(restart_votes=sorted(r.get('restart_votes', set())), restart_revision=r['revision'])
    return state

async def update_state(r): await broadcast(r, room_state(r))

async def maybe_start(r):
    if ROOMS.get(r['code']) is not r or r['phase'] != 'lobby' or len(r['players']) < 2 or not r['song']:
        return False
    if r['mode'] == 'versus' and (r['versus_stage'] != 'round' or len(r['players']) != 2):
        return False
    if r['mode'] == 'teams' and not teams_balanced(r['players']):
        return False
    if not all(p['ready'] and p['prepared'] for p in r['players']):
        return False
    print(f"[PVP READY] all participants confirmed room={r['code']} revision={r['revision']}", flush=True)
    await start_match(r)
    return True

def clear_score(player):
    player.update(score=0, accuracy=0.0, accuracy_known=player['bot'], accuracy_estimated=False,
                  miss=0, max_combo=0, finished=False, progress=-1.0, notes_passed=0, notes_total=0)
    player.pop('target_score', None)

def new_player(room, ws, nickname, bot=False, judge_capable=False, handicap_capable=False):
    used_slots = {p['slot'] for p in room['players']}
    slot = next(i for i in range(room['max_players']) if i not in used_slots)
    team = slot % 2
    if room.get('mode') == 'teams':
        count_a = sum(p['team'] == 0 for p in room['players'])
        count_b = len(room['players']) - count_a
        if count_a != count_b:
            team = 0 if count_a < count_b else 1
    player = dict(ws=ws, slot=slot, nickname=nickname, bot=bot, ready=bot, prepared=bot, team=team)
    if room.get('mode') == 'ffa' and judge_capable:
        player['judge'] = DEFAULT_FFA_JUDGE
    if not bot and handicap_capable:
        player['handicap_capable'] = True
    clear_score(player)
    room['players'].append(player)
    return player

def bot_accuracy(score):
    """Round the score-derived percentage half up, using integer arithmetic."""
    return ((score + 50) // 100) / 100

def initialize_bot_targets(room):
    """One independent uniform, integer-precision target per bot per match."""
    for player in room['players']:
        if player['bot']:
            player['target_score'] = BOT_MIN_SCORE + secrets.randbelow(BOT_MAX_SCORE - BOT_MIN_SCORE + 1)

def receive_score(player, packet):
    """Save the human sample before publishing the combined room standings."""
    progress = packet.get('progress')
    valid_progress = type(progress) in (int, float) and max(0, player['progress']) <= progress <= 1
    if valid_progress:
        player['progress'] = float(progress)
    passed, total = packet.get('notes_passed'), packet.get('notes_total')
    valid_notes = (type(passed) is int and type(total) is int and 1 <= total <= MAX_CHART_NOTES
                   and player['notes_total'] in (0, total) and player['notes_passed'] <= passed <= total)
    if valid_notes:
        player.update(notes_passed=passed, notes_total=total)
    score = packet.get('score')
    if 'score' in packet and (type(score) is not int or not player['score'] <= score <= 1_000_000_000):
        return valid_notes or valid_progress
    if score is not None:
        player['score'] = score
    accuracy = packet.get('accuracy')
    valid_accuracy = type(accuracy) in (float, int) and 0 <= accuracy <= 100
    if valid_accuracy:
        player['accuracy'] = float(accuracy)
        player['accuracy_known'] = True
        player['accuracy_estimated'] = packet.get('accuracy_estimated') is True
    for field in ('miss', 'max_combo'):
        value = packet.get(field)
        if type(value) is int and 0 <= value <= 1_000_000:
            player[field] = value
    return score is not None or valid_accuracy or valid_notes or valid_progress

def advance_match(room):
    humans = [p for p in room['players'] if not p['bot']]
    finished = all(p['finished'] for p in humans)
    passed, total = chart_clock(humans)
    playback_progress = max(0.0, max(p['progress'] for p in humans))
    for player in room['players']:
        if player['bot']:
            target = player['target_score']
            chart_score = target * passed // total if total else int(target * playback_progress)
            score = target if finished else max(player['score'], min(target - 1, chart_score))
            player.update(score=score, accuracy=bot_accuracy(score), finished=finished)
    if finished:
        if room.get('mode') == 'teams':
            room['team_finished_players'] = [player.copy() for player in room['players']]
        room['phase'] = 'finished'
        versus_record_round(room)

def versus_valid_chart(value):
    """A chart candidate is a playable (song, MODE, KEY, displayed star) tuple."""
    if not isinstance(value, str) or len(value) > 220 or any(ord(c) < 32 for c in value):
        return False
    parts = value.split('|')
    return (len(parts) == 4 and all(x and x.strip() == x for x in parts)
            and parts[2] in ('Key4', 'Key5', 'Key6')
            and bool(re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,24}', parts[1]))
            and bool(re.fullmatch(r'[0-9]{1,2}', parts[3]))
            and VERSUS_MIN_LEVEL <= int(parts[3]) <= VERSUS_MAX_LEVEL)


def versus_play_signature(candidate):
    # Do not pass the matchmaking-only ★ level into the existing song protocol.
    # The native game resolves exactly the original rootFileName|MODE|KEY pattern.
    if not versus_valid_chart(candidate):
        raise ValueError('Invalid random-versus candidate')
    return candidate.rsplit('|', 1)[0]


def versus_initialize(room):
    # Keep the host's selected ranges/judges on rematch, reset all sampled state.
    room.update(versus_stage='setup', versus_candidates=[], versus_tracks=[],
                versus_bans={}, versus_ban_turn=0, versus_pools={}, versus_uploads={},
                versus_wins={0: 0, 1: 0}, versus_index=0,
                versus_level_min=room.get('versus_level_min', 1),
                versus_level_max=room.get('versus_level_max', 30),
                versus_judges=list(room.get('versus_judges', [1, 1, 1])),
                versus_winner='', versus_history=[], versus_round_recorded=False,
                versus_category=room.get('versus_category', 'ALL'),
                versus_key_filter=room.get('versus_key_filter', '46'),
                versus_pick_mode=room.get('versus_pick_mode', 'random'),
                versus_custom=list(room.get('versus_custom', [])))


async def versus_set_range(room, ws, minimum, maximum):
    if room['phase'] != 'lobby' or room['versus_stage'] not in ('setup', 'pool'):
        await send(ws, dict(op='versus_error', message='Star range can only change before BAN')); return
    if type(minimum) is not int or type(maximum) is not int or not VERSUS_MIN_LEVEL <= minimum <= maximum <= VERSUS_MAX_LEVEL:
        await send(ws, dict(op='versus_error', message='Invalid star range (1-50; min <= max)')); return
    if (minimum, maximum) == (room['versus_level_min'], room['versus_level_max']): return
    room['versus_level_min'], room['versus_level_max'] = minimum, maximum
    room['versus_stage'] = 'setup'   # explicit new draw required
    room['versus_pools'].clear()
    room['versus_uploads'].clear()
    print(f"[PVP VERSUS] range room={room['code']} ★{minimum}-★{maximum} invalidated uploads", flush=True)
    await reset_round(room, message=f'Star range changed to {minimum}-{maximum}; both players must re-upload charts')


async def versus_set_filter(room, ws, category, keys, pick_mode):
    if room['phase'] != 'lobby' or room['versus_stage'] not in ('setup', 'pool'):
        await send(ws, dict(op='versus_error', message='Filters cannot change after BAN')); return
    if (not isinstance(category, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,49}', category) or
        keys not in ('4', '6', '46') or pick_mode not in ('random', 'custom')):
        await send(ws, dict(op='versus_error', message='Invalid category/key/custom filter')); return
    if (category, keys, pick_mode) == (room['versus_category'], room['versus_key_filter'], room['versus_pick_mode']): return
    room.update(versus_category=category, versus_key_filter=keys, versus_pick_mode=pick_mode,
                versus_stage='setup')
    room['versus_pools'].clear(); room['versus_uploads'].clear()
    # Switching filters invalidates custom selections; never silently play a stale list.
    room['versus_custom'] = []
    print(f"[PVP VERSUS FILTER] room={room['code']} category={category} keys={keys} pick={pick_mode}", flush=True)
    await reset_round(room, message='Filter changed; upload filtered catalogues after host confirms draw')


async def versus_set_custom(room, ws, charts):
    if room['phase'] != 'lobby' or room['versus_stage'] not in ('setup', 'pool'):
        await send(ws, dict(op='versus_error', message='Custom charts must be set before BAN')); return
    if (room['versus_pick_mode'] != 'custom' or not isinstance(charts, list) or
        len(charts) != VERSUS_CANDIDATES or len(set(map(str, charts))) != VERSUS_CANDIDATES or
        any(not versus_valid_chart(item) for item in charts)):
        await send(ws, dict(op='versus_error', message='Select exactly five different valid custom charts')); return
    if any(not room['versus_level_min'] <= int(v.rsplit('|', 1)[-1]) <= room['versus_level_max'] for v in charts):
        await send(ws, dict(op='versus_error', message='Custom chart outside selected star range')); return
    if any(chart.split('|')[2] not in ({'4': ('Key4',), '6': ('Key6',), '46': ('Key4', 'Key6')}[room['versus_key_filter']]) for chart in charts):
        await send(ws, dict(op='versus_error', message='Custom chart outside selected key filter')); return
    room['versus_custom'] = list(charts)
    print(f"[PVP VERSUS CUSTOM] room={room['code']} selected={charts}", flush=True)
    if room['versus_stage'] == 'pool':
        room['versus_stage'] = 'setup'
        room['versus_pools'].clear(); room['versus_uploads'].clear()
        await reset_round(room, message='Custom five changed; host must start a new draw with fresh chart catalogues')
    else:
        await update_state(room)


async def versus_draw(room, ws):
    if room['versus_stage'] != 'setup' or room['phase'] != 'lobby':
        await send(ws, dict(op='versus_error', message='Draw is available only during host setup')); return
    if len(room['players']) != 2:
        await send(ws, dict(op='versus_error', message='Two players must join before the five-chart draw')); return
    if room['versus_pick_mode'] == 'custom' and len(room['versus_custom']) != VERSUS_CANDIDATES:
        await send(ws, dict(op='versus_error', message='Choose five custom charts before starting the draw')); return
    room['versus_stage'] = 'pool'
    room['versus_pools'].clear()
    room['versus_uploads'].clear()
    print(f"[PVP VERSUS] draw requested room={room['code']} ★{room['versus_level_min']}-★{room['versus_level_max']}", flush=True)
    await reset_round(room, message='Host confirmed star range: both players upload native charts now')


async def versus_set_judge(room, ws, index, judge):
    if room['versus_stage'] == 'complete' or room['phase'] == 'playing':
        await send(ws, dict(op='versus_error', message='Judge mode cannot change during/after play')); return
    if type(index) is not int or not 0 <= index < 3 or not valid_judge(judge):
        await send(ws, dict(op='versus_error', message='Invalid round/judge mode')); return
    if room['versus_stage'] == 'round' and index < room['versus_index']:
        await send(ws, dict(op='versus_error', message='Completed round cannot be modified')); return
    if room['versus_stage'] == 'round' and room['phase'] == 'finished' and index <= room['versus_index']:
        await send(ws, dict(op='versus_error', message='Round is already finished')); return
    if room['versus_judges'][index] == judge: return
    room['versus_judges'][index] = judge
    print(f"[PVP VERSUS JUDGE] room={room['code']} round={index+1} mode={JUDGE_NAMES[judge]}", flush=True)
    if room['versus_stage'] == 'round' and index == room['versus_index']:
        # Increment revision and invalidate each player's ready/prepared receipt.
        await reset_round(room, song=versus_play_signature(room['versus_tracks'][index]),
                          message='Host changed round judgement; both players must F9 again')
    else:
        await update_state(room)


async def versus_offer_pool(room, player, raw, part, total):
    if room['versus_stage'] != 'pool' or room['phase'] != 'lobby':
        await send(player['ws'], dict(op='versus_error', message='Song pool is not open')); return
    if (type(part) is not int or type(total) is not int or not 0 <= part < total <= VERSUS_MAX_PARTS or
        not isinstance(raw, list) or not 1 <= len(raw) <= VERSUS_POOL_LIMIT or
        any(not versus_valid_chart(x) for x in raw)):
        await send(player['ws'], dict(op='versus_error', message='Invalid native chart chunk/level (100 per part, ★1-50)')); return
    if any(x.split('|')[2] not in ({'4': ('Key4',), '6': ('Key6',), '46': ('Key4', 'Key6')}[room['versus_key_filter']]) for x in raw):
        await send(player['ws'], dict(op='versus_error', message='A chart is outside the host-selected 4/6 key filter')); return
    if any(not room['versus_level_min'] <= int(x.rsplit('|', 1)[-1]) <= room['versus_level_max'] for x in raw):
        await send(player['ws'], dict(op='versus_error', message='A chart is outside the host-selected star range')); return
    slot = player['slot']
    upload = room['versus_uploads'].get(slot)
    if upload is None or (part == 0 and 0 in upload['parts'] and upload['parts'][0] != raw):
        upload = {'total': total, 'parts': {}}
        room['versus_uploads'][slot] = upload
        room['versus_pools'].pop(slot, None)
    if upload['total'] != total or (part in upload['parts'] and upload['parts'][part] != raw):
        await send(player['ws'], dict(op='versus_error', message='Inconsistent chart upload; restart from chunk 0')); return
    upload['parts'][part] = raw
    if len(upload['parts']) != total: return
    all_charts = [item for k in range(total) for item in upload['parts'][k]]
    if len(all_charts) > VERSUS_MAX_UPLOAD or len(set(all_charts)) < 5:
        await send(player['ws'], dict(op='versus_error', message='Invalid complete chart upload (5-12000 unique charts)')); return
    room['versus_pools'][slot] = set(all_charts)
    print(f"[PVP VERSUS] pool complete room={room['code']} slot={slot} size={len(room['versus_pools'][slot])} chunks={total} ★{room['versus_level_min']}-★{room['versus_level_max']}", flush=True)
    if len(room['players']) != 2 or len(room['versus_pools']) != 2:
        await update_state(room); return
    common = sorted(set.intersection(*room['versus_pools'].values()))
    if room['versus_pick_mode'] == 'custom' and (
            len(room['versus_custom']) != VERSUS_CANDIDATES or
            any(chart not in common for chart in room['versus_custom'])):
        room['versus_stage'] = 'setup'
        room['versus_pools'].clear(); room['versus_uploads'].clear()
        await reset_round(room, message='Custom five not shared by both players; choose five common charts and redraw')
        await broadcast(room, dict(op='versus_error', message='One or more custom charts are not in the opponent library; choose a new custom five'))
        return
    if len(common) < VERSUS_CANDIDATES:
        await broadcast(room, dict(op='versus_error', message='Both players have fewer than five common charts in the star range; change range or key availability'))
        await update_state(room); return
    # Server picks ONCE from the complete filtered intersection. BAN removes only
    # from this immutable five; never draw a fresh three from the complete pool.
    if room['versus_pick_mode'] == 'custom':
        chosen = room['versus_custom']
        if len(chosen) != VERSUS_CANDIDATES or any(chart not in common for chart in chosen):
            room['versus_stage'] = 'setup'
            room['versus_pools'].clear(); room['versus_uploads'].clear()
            await reset_round(room, message='Custom list contains chart unavailable to opponent. Host must select five shared charts and redraw')
            await broadcast(room, dict(op='versus_error', message='One or more custom charts are missing from the opponent catalog; select five shared charts'))
            return
        room['versus_candidates'] = list(chosen)
    else:
        room['versus_candidates'] = secrets.SystemRandom().sample(common, VERSUS_CANDIDATES)
    room['versus_stage'] = 'ban'
    room['versus_ban_turn'] = min(p['slot'] for p in room['players'])
    print(f"[PVP VERSUS] BAN room={room['code']} 5 locked={room['versus_candidates']}", flush=True)
    await update_state(room)


async def versus_apply_ban(room, player, index):
    if room['phase'] != 'lobby' or room['versus_stage'] != 'ban':
        await send(player['ws'], dict(op='versus_error', message='BAN phase is no longer active')); return
    if type(index) is not int or not 0 <= index < VERSUS_CANDIDATES:
        await send(player['ws'], dict(op='versus_error', message='Invalid BAN index')); return
    if player['slot'] != room['versus_ban_turn'] or player['slot'] in room['versus_bans']:
        await send(player['ws'], dict(op='versus_error', message='Not your BAN turn')); return
    if index in room['versus_bans'].values():
        await send(player['ws'], dict(op='versus_error', message='This chart was already banned')); return
    room['versus_bans'][player['slot']] = index
    print(f"[PVP VERSUS] BAN room={room['code']} slot={player['slot']} index={index}", flush=True)
    if len(room['versus_bans']) == 1:
        room['versus_ban_turn'] = next(p['slot'] for p in room['players'] if p['slot'] not in room['versus_bans'])
        await update_state(room); return
    room['versus_tracks'] = [s for i, s in enumerate(room['versus_candidates']) if i not in room['versus_bans'].values()]
    room['versus_stage'] = 'round'
    room['versus_index'] = 0
    room['versus_round_recorded'] = False
    await reset_round(room, song=versus_play_signature(room['versus_tracks'][0]))


def versus_record_round(room):
    if room.get('mode') != 'versus' or room['phase'] != 'finished' or room.get('versus_round_recorded'):
        return
    room['versus_round_recorded'] = True
    ranked = sorted(room['players'], key=ranking_key)
    winner_slot = -1 if len(ranked) != 2 or ranking_key(ranked[0]) == ranking_key(ranked[1]) else ranked[0]['slot']
    if winner_slot >= 0:
        room['versus_wins'][winner_slot] = room['versus_wins'].get(winner_slot, 0) + 1
    room['versus_history'].append(dict(song=room['song'], winner_slot=winner_slot,
                                       scores={str(p['slot']): p['score'] for p in room['players']}))
    print(f"[PVP VERSUS] round result room={room['code']} chart={room['versus_index'] + 1} winner_slot={winner_slot} wins={room['versus_wins']}", flush=True)
    if max(room['versus_wins'].values()) >= 2 or (room['versus_index'] >= 2 and winner_slot >= 0):
        room['versus_stage'] = 'complete'
        if room['versus_wins'][0] == room['versus_wins'][1]:
            room['versus_winner'] = 'TIE'
        else:
            winning_slot = max(room['versus_wins'], key=lambda n: room['versus_wins'][n])
            room['versus_winner'] = next((p['nickname'] for p in room['players'] if p['slot'] == winning_slot), 'TIE')
        print(f"[PVP VERSUS] series complete room={room['code']} winner={room['versus_winner']}", flush=True)


async def versus_next(room):
    if room['versus_stage'] != 'round' or room['phase'] != 'finished': return False
    last = room['versus_history'][-1] if room['versus_history'] else {}
    if last.get('winner_slot', -1) >= 0:
        room['versus_index'] += 1
    # A tied chart is replayed (does not consume one of the three charts).
    if room['versus_index'] >= len(room['versus_tracks']):
        room['versus_stage'] = 'complete'
        await update_state(room)
        return True
    room['versus_round_recorded'] = False
    await reset_round(room, song=versus_play_signature(room['versus_tracks'][room['versus_index']]))
    return True


async def start_match(r):
    # The phase transition is performed synchronously BEFORE any await: idempotent gate.
    if r['phase'] != 'lobby' or (r['mode'] == 'versus' and r['versus_stage'] != 'round'): return
    r['phase'] = 'playing'
    print(f"[PVP START] room={r['code']} revision={r['revision']} song={r['song']}", flush=True)
    for p in r['players']:
        clear_score(p)
    initialize_bot_targets(r)
    await broadcast(r, room_state(r), dict(op='start_signal', song=r['song'], revision=r['revision'], delay_ms=START_DELAY_MS))

async def reset_round(room, message=None, song='', song_title=None):
    print(f"[PVP SONG] room={room['code']} revision={room['revision'] + 1} song={song or '(none)'}; invalidate ready/prepared", flush=True)
    if song_title is None:
        song_title = room.get('song_title', '') if song == room['song'] else ''
    room.update(phase='lobby', song=song, song_title=song_title, revision=room['revision'] + 1, restart_votes=set())
    room.pop('team_finished_players', None)
    for player in room['players']:
        clear_score(player)
        player.update(ready=player['bot'], prepared=player['bot'])
    packets = [room_state(room)]
    if song:
        packets.append(dict(op='prepare_song', song=song, revision=room['revision']))
    if message:
        packets.append(dict(op='round_cancelled', message=message))
    await broadcast(room, *packets)

async def set_room_judge(room, ws, player, judge, revision):
    mode = room['mode']
    if not player or player['bot'] or mode not in ('teams', 'ffa'):
        message = '이 방에서는 이 방식으로 판정을 변경할 수 없습니다.'
    elif mode == 'teams' and room['host'] is not ws:
        message = '팀전 판정은 방장만 변경할 수 있습니다.'
    elif mode == 'ffa' and player.get('judge') is None:
        message = '개인 판정을 설정하려면 개편판이 필요합니다.'
    elif mode == 'ffa' and player.get('handicap_judge') is not None:
        message = '방장이 이 참가자의 판정을 지정했습니다.'
    elif room['phase'] != 'lobby' or type(revision) is not int or revision != room['revision']:
        message = '판정은 현재 경기의 준비 단계에서 변경할 수 있습니다.'
    elif not valid_judge(judge):
        message = '지원하지 않는 판정입니다.'
    else:
        if mode == 'teams' and judge != room.get('team_judge', DEFAULT_TEAM_JUDGE):
            room['team_judge'] = judge
            await reset_round(room, message='방장이 팀전 판정을 변경했습니다. 다시 준비해 주세요.', song=room['song'])
        elif mode == 'ffa' and judge != player['judge']:
            player.update(judge=judge, ready=False)
            await update_state(room)
        await send(ws, dict(op='judge_result', ok=True, revision=room['revision'], message='판정 설정: ' + JUDGE_NAMES[judge]))
        return
    await send(ws, dict(op='judge_result', ok=False, revision=room['revision'], message=message))

async def set_roster_rule(room, ws, op, packet):
    slot, revision = packet.get('slot'), packet.get('revision')
    target = next((p for p in room['players'] if p['slot'] == slot), None) if type(slot) is int else None
    if room['host'] is not ws:
        message = '방장만 참가자별 설정을 변경할 수 있습니다.'
    elif room['phase'] != 'lobby' or type(revision) is not int or revision != room['revision']:
        message = '현재 경기의 대기실에서 변경해 주세요.'
    elif target is None or packet.get('nickname') != target['nickname']:
        message = '참가자를 찾을 수 없습니다.'
    elif op == 'team_set' and (room['mode'] != 'teams' or
                              type(packet.get('team')) is not int or packet['team'] not in (0, 1)):
        message = '팀전의 A팀 또는 B팀을 선택해 주세요.'
    elif op == 'handicap_set' and (target['bot'] or not target.get('handicap_capable')):
        message = '이 참가자는 개별 판정을 지원하지 않습니다.'
    elif op == 'handicap_set' and ('judge' not in packet or
                                  (packet['judge'] is not None and not valid_judge(packet['judge']))):
        message = '지원하지 않는 판정입니다.'
    else:
        if op == 'team_set':
            field, value, changed_message = 'team', packet['team'], '방장이 팀을 변경했습니다. 다시 준비해 주세요.'
        else:
            field, value, changed_message = 'handicap_judge', packet['judge'], '방장이 참가자의 판정을 변경했습니다. 다시 준비해 주세요.'
        if target.get(field) != value:
            target[field] = value
            await reset_round(room, message=changed_message, song=room['song'])
        await send(ws, dict(op='room_rules_result', ok=True, revision=room['revision'], message=changed_message))
        return
    await send(ws, dict(op='room_rules_result', ok=False, revision=room['revision'], message=message))

async def detach_room(ws, room, player):
    """Remove one socket from a match without closing its WebSocket or login."""
    room['members'].discard(ws)
    room['spectators'].discard(ws)
    player_left = player is not None and player in room['players']
    if player_left:
        room['players'].remove(player)
    host_left = ws is room['host']
    if host_left:
        room['host'] = next((p['ws'] for p in room['players'] if not p['bot']), None)
    if room['host'] is None:
        ROOMS.pop(room['code'], None)
        # Spectators may still have the room on their screens.
        await broadcast(room,dict(op='room_closed',message='All players left'))
        room['spectators'].clear()
        room['members'].clear()
    else:
        if room['mode'] == 'versus':
            versus_initialize(room)
            await reset_round(room, message='Opponent left; versus restarted, waiting for a second player')
        elif room['mode'] == 'teams' and player_left and room['phase'] == 'playing':
            await reset_round(room, message='참가자가 나가 팀전이 취소됐습니다. 팀 인원을 맞춘 뒤 다시 준비해 주세요.',
                              song=room['song'])
        elif room['phase'] == 'playing':
            advance_match(room)
        if host_left and room['host'] is not None:
            await send(room['host'], dict(op='role', role='host'))
        await update_state(room)
        if room['phase'] == 'lobby':
            await maybe_start(room)


# Placement reuses the authenticated PvP socket. The public server source contains
# no player data. This per-account journal is separate from the login database.
PLACEMENT_VERSION = 1
placement_locks = {}
PLACE_END = {'finished', 'final_score', 'quit', 'exhausted', 'interrupted'}
PLACE_TIERS = (0, 8000, 8102, 8206, 8315, 8426, 8538, 8651, 8766, 8881, 8998,
               9113, 9227, 9340, 9452, 9563, 9670, 9754, 9833, 9902, 9959, 10000)

def settled_at_last(attempt):
    # Older journals used exhausted for every stage. Interpret the stored
    # stage-11 score without rewriting the attempt or inventing a stage-12 rate.
    score = attempt.get('points')
    return (attempt.get('state') in ('final_score', 'exhausted')
            and attempt.get('completed') == 11 and attempt.get('reached') == 12
            and attempt.get('retries') == 3 and type(score) is int and 8000 <= score <= 10000)

def place_summary(attempt):
    summary = {key: attempt.get(key, 0) for key in ('attempt','completed','reached','retries','points')}
    summary['state'] = 'final_score' if settled_at_last(attempt) else attempt.get('state', 'none')
    return summary

def place_snapshot(book):
    recent = [place_summary(item) for item in reversed(book['attempts'][-5:])]
    return dict(recent[0] if recent else place_summary({}), final_tier=finished_tier(book), recent=recent)

def finished_tier(book):
    for attempt in reversed(book['attempts']):
        cleared = attempt.get('state') == 'finished' and attempt.get('completed') == 12
        if not (cleared or settled_at_last(attempt)):
            continue
        score = attempt.get('points')
        if type(score) is int and 8000 <= score <= 10000:
            return max(i for i, threshold in enumerate(PLACE_TIERS) if score >= threshold)
    last = book.get('archived_tier', 0)
    return last if type(last) is int and 0 <= last < len(PLACE_TIERS) else 0

# A placement read must never stall admission, chart preparation or gameplay.
profile_cache = {}
profile_tasks = set()

def remember_tier(name, tier):
    if type(tier) is not int or not 0 <= tier < len(PLACE_TIERS):
        return
    if len(profile_cache) >= 512 and name not in profile_cache:
        profile_cache.pop(next(iter(profile_cache)))
    profile_cache[name] = (time.monotonic() + 60, tier)

async def load_room_tier(room, player):
    name = player['nickname']
    try:
        # Resolve by the authenticated name only. No placement details in room packets.
        cached = profile_cache.get(name)
        if not cached or cached[0] <= time.monotonic():
            state = await asyncio.wait_for(place_store(name, {'action':'status'}), timeout=10)
            if profile_cache.get(name) is cached:
                remember_tier(name, state['final_tier'])
        if (ROOMS.get(room['code']) is not room or
                not any(p is player for p in room['players']) or
                player['ws'] not in room['members'] or name not in profile_cache):
            return
        player['placement_tier'] = profile_cache[name][1]
        if room['phase'] == 'lobby':
            await update_state(room)
    except Exception:
        # Unavailable (-1) differs from a confirmed unplaced account (0).
        print('Room placement lookup unavailable', flush=True)

def place_apply(book, d, now):
    """Validate a transition on a freshly loaded journal. Only acknowledged
    writes advance the client. Playback and score evidence are client-reported."""
    action, run, seq = d.get('action'), d.get('exam'), d.get('seq')
    rows = book['attempts']
    a = rows[-1] if rows else None
    if action == 'status':
        return False
    if not isinstance(run, str) or not re.fullmatch('[0-9a-f]{32}', run) or type(seq) is not int:
        raise ValueError('request')
    if a and a['exam'] == run and a['seq'] == seq and a['last'] == d['req']:
        return False
    if action == 'begin':
        count = a['attempt'] if a else 0
        if seq != 1 or type(d.get('previous')) is not int or d['previous'] != count or any(item['exam'] == run for item in rows):
            raise ValueError('changed')
        if a and a['state'] not in PLACE_END:
            a.update(state='interrupted', closed=now)
        a = dict(exam=run, attempt=count+1, state='ready', completed=0, reached=0,
                 retries=0, points=8000, tier=1, stages=[], started=now)
        rows.append(a)
    else:
        if not a or a['exam'] != run or seq != a['seq']+1 or a['state'] in PLACE_END:
            raise ValueError('changed')
        stage = d.get('stage')
        if type(stage) is not int or stage != a['completed']+1 or stage > 12:
            raise ValueError('stage')
        if action == 'quit':
            a['state'] = 'quit'
        elif action == 'play' and a['state'] == 'ready':
            pick = d.get('song')
            if type(pick) is not int or not 3*(stage-1) <= pick < 3*stage:
                raise ValueError('song')
            a['stages'].append(dict(stage=stage, song=pick, started=now, retries=0))
            a.update(reached=stage, state='playing')
        elif a['state'] != 'playing':
            raise ValueError('state')
        elif action == 'retry' and a['retries'] < 3:
            a['retries'] += 1
            a['stages'][-1]['retries'] += 1
        elif action == 'exhausted' and a['retries'] == 3:
            # Keep the last confirmed score and tier. Do not add a rate or
            # mark stage 12 cleared when the final attempt ends in game over.
            if stage == 12 and a['completed'] == 11 and a['reached'] == 12:
                a['state'] = 'final_score'
                a['stages'][-1]['failed'] = now
            else:
                a['state'] = 'exhausted'
        elif action == 'confirm':
            rate, points = d.get('rate'), d.get('points')
            if type(rate) is not int or not 8000 <= rate <= 10000 or type(points) is not int:
                raise ValueError('score')
            total = sum(s['rate'] for s in a['stages'][:-1])+rate+(12-stage)*8000
            # Game scores use single precision and truncate the mean.
            if not 8000 <= points <= 10000 or abs(points-total//12)>1:
                raise ValueError('score')
            a['stages'][-1].update(rate=rate, confirmed=now)
            a.update(completed=stage, points=points, tier=max(i for i,v in enumerate(PLACE_TIERS) if points>=v),
                     state='finished' if stage==12 else 'ready')
        else:
            raise ValueError('state')
    a.update(updated=now, seq=seq, last=d['req'])
    return True

async def place_store(name, d):
    import aiohttp
    from urllib.parse import quote
    if not AUTH_ON or not safe_name(name):
        raise RuntimeError('storage')
    root = 'https://api.github.com/repos/'+GITHUB_REPO
    base = root+'/contents/placement/v1/'+quote(name, safe='')+'/'
    headers = {'Authorization': 'Bearer '+GITHUB_TOKEN,'Accept':'application/vnd.github+json','Cache-Control':'no-cache'}
    async with ClientSession(headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as client:
        async with client.get(root, allow_redirects=False) as check:
            if check.status != 200 or (await check.json()).get('private') is not True:
                raise RuntimeError('private storage required')
        async def write(path, body, sha=None):
            blob = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()
            payload = dict(message='Record placement progress',content=base64.b64encode(blob).decode())
            if sha: payload['sha'] = sha
            async with client.put(base+path,json=payload,allow_redirects=False) as response:
                if response.status in (200,201): return
                if not sha and response.status in (409,422) and path.startswith('archive-'):
                    async with client.get(base+path,allow_redirects=False) as old:
                        if old.status==200 and base64.b64decode((await old.json())['content'])==blob: return
                raise RuntimeError('write failed')
        async with client.get(base+'history.json', allow_redirects=False) as response:
            if response.status == 404:
                book, sha = dict(nickname=name, format=1, attempts=[]), None
            elif response.status == 200:
                doc = await response.json()
                book, sha = json.loads(base64.b64decode(doc['content'])),doc['sha']
                if book.get('nickname')!=name or book.get('format')!=1 or not isinstance(book.get('attempts'),list) or not sha:
                    raise RuntimeError('invalid journal')
            else: raise RuntimeError('read failed')
        if place_apply(book,d,int(time.time())):
            if len(book['attempts'])>100:
                # Only archive closed, immutable runs. The current run stays in history.
                old=book['attempts'][:80]
                book['archived_tier']=finished_tier(dict(attempts=old, archived_tier=book.get('archived_tier',0)))
                await write('archive-%06d.json'%old[0]['attempt'],dict(nickname=name,format=1,attempts=old))
                book['attempts']=book['attempts'][80:]
            await write('history.json',book,sha)
        return place_snapshot(book)

async def placement_packet(ws, name, token, d, in_room):
    req=d.get('req')
    if not isinstance(req,str) or not re.fullmatch('[0-9a-f]{32}',req): return
    result=dict(op='placement_v1',req=req,ok=False)
    if not name or not token: result['error']='login'
    elif in_room: result['error']='room'
    elif d.get('action') not in ('status','begin','play','retry','quit','confirm','exhausted'):
        result['error']='request'
    else:
        try:
            # Check revocation and resolve the canonical nickname on the server.
            canonical=await resume_session(token)
            if not canonical or canonical.casefold()!=name.casefold():
                result['error']='login'
            else:
                lock=placement_locks.setdefault(canonical,asyncio.Lock())
                async with lock:
                    state=await place_store(canonical,d)
                    remember_tier(canonical, state['final_tier'])
                result.update(state,ok=True,player=canonical)
        except ValueError as exc:
            code=str(exc)
            result['error']=code if code in ('request','stage','score','song','state','changed') else 'storage'
        except Exception:
            result['error']='storage'
    await ws.send_str(json.dumps(result,ensure_ascii=False,separators=(',',':')))


async def websocket(request):
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=65536)
    await ws.prepare(request)
    room = None; player = None; name = None; current_token = None
    try:
        async for msg in ws:
            if msg.type != web.WSMsgType.TEXT: break
            try: d = json.loads(msg.data)
            except (ValueError, TypeError): await send(ws,dict(op='error',message='Invalid JSON'));continue
            if not isinstance(d, dict): continue
            op = d.get('op')
            if room is not None and ROOMS.get(room['code']) is not room:
                room = None; player = None
            if op in ('register','login') and room is None:
                try: ok, message = await authenticate(d.get('nickname'),d.get('password'),op=='register')
                except Exception as exc: ok, message = False, 'Account backend unavailable'; print('Account error:',repr(exc),flush=True)
                if ok:
                    name = d['nickname']
                    try:
                        current_token = await issue_session(name)
                        await send(ws,dict(op='auth',ok=True,nickname=name,session=current_token,message=message))
                    except Exception as exc:
                        print('Session issuance failed:',repr(exc),flush=True)
                        name=None; current_token=None
                        await send(ws,dict(op='auth',ok=False,message='Session persistence unavailable'))
                else: await send(ws,dict(op='auth',ok=False,message=message))
            elif op == 'resume':
                try:
                    resumed = await resume_session(d.get('session'))
                    if resumed:
                        name = resumed; current_token = d['session']
                        await send(ws,dict(op='auth',ok=True,nickname=name,message='Session restored'))
                    else: await send(ws,dict(op='auth',ok=False,expired=True,message='Session invalid; log in again'))
                except Exception as exc:
                    print('Session resume failed:',repr(exc),flush=True)
                    await send(ws,dict(op='auth',ok=False,message='Session backend temporarily unavailable'))
            elif op == 'logout':
                if room:
                    await detach_room(ws,room,player)
                    room=None; player=None
                try:
                    await revoke_session(name,current_token)
                except Exception as exc:
                    print('Session revoke failed:',repr(exc),flush=True)
                    await send(ws,dict(op='error',message='Logout could not revoke session; try again'))
                    continue
                name=None; current_token=None
                await send(ws,dict(op='logged_out',message='Logged out'))
            elif op == 'placement_v1':
                await placement_packet(ws,name,current_token,d,room is not None)
            elif op == 'list_rooms':
                await send(ws,dict(op='rooms',version=VERSION,teams_version=TEAMS_VERSION,judges_version=JUDGES_VERSION,
                                   handicaps_version=HANDICAPS_VERSION,rooms=[dict(code=r['code'],name=r['name'],players=len(r['players']),max_players=r['max_players'],mode=r['mode']) for r in ROOMS.values() if r['public'] and r['phase']=='lobby']))
            elif op in ('create','join','spectate') and room is None:
                if not name:
                    await send(ws,dict(op='error',message='Login first (configure private GitHub profile repository)'));continue
                if op=='create':
                    mode = d.get('mode','ffa')
                    if mode not in ('ffa','teams','versus'): mode='ffa'
                    max_players = d.get('max_players',4)
                    if type(max_players)!=int or not 2<=max_players<=MAX_CLIENTS: max_players=4
                    if mode == 'teams':
                        if not supports_team_judges(d):
                            await send(ws, dict(op='error', message='팀전에 참가하려면 팀전 개편판이 필요합니다.')); continue
                        if max_players % 2:
                            await send(ws, dict(op='error', message='팀전의 최대 인원은 짝수여야 합니다.')); continue
                    if mode == 'versus':
                        if d.get('versus_version') != 3:
                            await send(ws, dict(op='error', message='Versus requires v0.17.0 client')); continue
                        max_players = 2
                    code = secrets.token_hex(3).upper()
                    room = dict(code=code,name=str(d.get('name','WJMAX PvP'))[:30],host=ws,players=[],spectators=set(),members={ws},
                                max_players=max_players,mode=mode,public=d.get('public',True) is True,phase='lobby',song='',revision=0,restart_votes=set(),
                                broadcast_lock=asyncio.Lock())
                    if mode == 'versus': versus_initialize(room)
                    ROOMS[code]=room
                else:
                    code = str(d.get('code','')).upper().strip()
                    room = ROOMS.get(code)
                    if not room:
                        await send(ws,dict(op='error',message='Room not found'));continue
                    if room['mode'] == 'teams' and not supports_team_judges(d):
                        await send(ws, dict(op='error', message='팀전에 참가하려면 팀전 개편판이 필요합니다.')); room=None; continue
                    if op=='join' and room['mode'] == 'versus' and d.get('versus_version') != 3:
                        await send(ws,dict(op='error',message='Versus mode requires v0.17.0 client (level/judge protocol v3)'));room=None;continue
                    if op=='join' and (room['phase']!='lobby' or len(room['players'])>=room['max_players']):
                        await send(ws,dict(op='error',message='Room is full or already playing'));room=None;continue
                    room['members'].add(ws)
                if op!='spectate':
                    advertised = d.get('judges_version')
                    handicap = d.get('handicaps_version')
                    player = new_player(room, ws, name, judge_capable=type(advertised) is int and advertised == JUDGES_VERSION,
                                        handicap_capable=type(handicap) is int and handicap == HANDICAPS_VERSION)
                    player['icon_id'] = clean_icon(d.get('icon_id'))
                else: room['spectators'].add(ws)
                await send(ws,dict(op='joined',role='host' if room['host'] is ws else ('spectator' if op=='spectate' else 'guest'),code=room['code'],slot=player['slot'] if player else -1))
                await update_state(room)
                if player:
                    task = asyncio.create_task(load_room_tier(room, player))
                    profile_tasks.add(task)
                    task.add_done_callback(profile_tasks.discard)
                if player and room['phase'] == 'lobby' and room['song']:
                    await send(ws,dict(op='prepare_song',song=room['song'],revision=room['revision']))
            elif room is not None:
                is_host = room['host'] is ws
                phase = room['phase']
                # Older clients may omit the revision on actions other than prepared.
                revision = d.get('revision', room['revision'])
                current_round = type(revision) is int and revision == room['revision']
                if op == 'chart_pool' and player and room['mode'] == 'versus' and current_round:
                    await versus_offer_pool(room, player, d.get('charts'), d.get('part'), d.get('total'))
                elif op == 'versus_range' and room['mode'] == 'versus' and is_host and current_round:
                    await versus_set_range(room, ws, d.get('min_level'), d.get('max_level'))
                elif op == 'versus_filter' and room['mode'] == 'versus' and is_host and current_round:
                    await versus_set_filter(room, ws, d.get('category'), d.get('keys'), d.get('pick_mode'))
                elif op == 'versus_custom' and room['mode'] == 'versus' and is_host and current_round:
                    await versus_set_custom(room, ws, d.get('charts'))
                elif op == 'versus_draw' and room['mode'] == 'versus' and is_host and current_round:
                    await versus_draw(room, ws)
                elif op == 'versus_judge' and room['mode'] == 'versus':
                    if is_host and current_round:
                        await versus_set_judge(room, ws, d.get('index'), d.get('judge'))
                    else:
                        await send(ws, dict(op='versus_error', message='버서스 판정은 현재 방장만 변경할 수 있습니다.'))
                elif op == 'judge_set':
                    await set_room_judge(room, ws, player, d.get('judge'), d.get('revision'))
                elif op in ('team_set', 'handicap_set'):
                    await set_roster_rule(room, ws, op, d)
                elif op == 'versus_ban' and player and room['mode'] == 'versus' and current_round:
                    await versus_apply_ban(room, player, d.get('index'))
                elif op == 'versus_next' and is_host and room['mode'] == 'versus' and current_round:
                    if not await versus_next(room):
                        await send(ws,dict(op='versus_error',message='Cannot advance before both players finish'))
                elif op == 'versus_restart' and is_host and room['mode'] == 'versus' and phase == 'finished' and room['versus_stage'] == 'complete' and current_round:
                    versus_initialize(room)
                    await reset_round(room, message='New versus: both players must send chart lists')
                elif op == 'bot_add' and room['mode'] == 'versus':
                    await send(ws,dict(op='versus_error',message='Bots are disabled in 1v1 Versus'))
                elif op == 'bot_remove' and room['mode'] == 'versus':
                    await send(ws,dict(op='versus_error',message='Bots are disabled in 1v1 Versus'))
                elif op=='bot_add' and is_host and phase=='lobby':
                    if len(room['players']) >= room['max_players']:
                        await send(ws,dict(op='error',message='Room is full'))
                    else:
                        used = {p['nickname'] for p in room['players']}
                        bot_name = next(f'Bot {i}' for i in range(1, MAX_CLIENTS + 1) if f'Bot {i}' not in used)
                        bot = new_player(room, None, bot_name, bot=True)
                        await update_state(room)
                        await send(ws,dict(op='bot_added',message=bot['nickname']+' added'))
                        await maybe_start(room)
                elif op=='bot_remove' and is_host and phase=='lobby':
                    bots=[p for p in room['players'] if p['bot']]
                    if bots:
                        room['players'].remove(bots[-1]); await update_state(room)
                        await maybe_start(room)
                    else: await send(ws,dict(op='error',message='No bots in room'))
                elif op=='bot_test_start':
                    await send(ws,dict(op='error',message='Select a song and ready up to play with bots'))
                elif op=='song' and room['mode'] == 'versus':
                    await send(ws,dict(op='versus_error',message='Versus charts are selected by the server after BAN'))
                elif op=='song':
                    song=d.get('song','')
                    if not is_host or phase not in ('lobby', 'finished'):
                        await send(ws, dict(op='error', message='The host can choose a chart before or after a match'))
                    elif not current_round:
                        await send(ws, dict(op='error', message='The chart already changed. Select it again if needed'))
                    elif isinstance(song, str) and song.strip() and len(song) <= 200:
                        title = clean_song_title(d.get('song_title')) if 'song_title' in d else None
                        await reset_round(room, song=song, song_title=title)
                    else:
                        await send(ws, dict(op='error', message='Invalid chart name'))
                elif op=='prepared':
                    # Explicit, individual receipt so local candidate-read success cannot be confused
                    # with server acceptance. Legacy clients without 'song' still work.
                    reason = ''
                    if player is None: reason = 'Not a player'
                    elif phase != 'lobby': reason = 'Round is not in lobby'
                    elif not room['song']: reason = 'Host has not selected a chart'
                    elif 'revision' not in d or not current_round: reason = 'Stale song revision'
                    elif d.get('ok') is not True and d.get('ok') is not False: reason = 'Invalid prepared flag'
                    elif d.get('ok') is True and 'song' in d and d['song'] != room['song']: reason = 'Chart mismatch: expected ' + room['song']
                    accepted = not reason
                    if accepted:
                        # Clearing readiness must work even after the candidate changes.
                        # Only prepared=true requires the exact server song signature.
                        player['prepared'] = d['ok'] is True
                        if not player['prepared']: player['ready'] = False
                    packet = dict(op='prepared_result', ok=accepted, prepared=player['prepared'] if player else False,
                                  revision=room['revision'], song=room['song'], message=reason or 'Prepared state accepted')
                    print(f"[PVP PREPARED] room={room['code']} player={name} accepted={accepted} requested={d.get('ok')} revision={revision} reason={reason or 'OK'}", flush=True)
                    await send(ws, packet)
                    if accepted:
                        await update_state(room)
                        await maybe_start(room)
                elif op=='ready':
                    reason = ''
                    if player is None: reason = 'Not a player'
                    elif phase != 'lobby': reason = 'Round is not in lobby'
                    elif not room['song']: reason = 'Host has not selected a chart'
                    elif not current_round: reason = 'Stale song revision'
                    elif d.get('ready') is True and not player['prepared']: reason = 'Chart not prepared/confirmed'
                    elif (d.get('ready') is True and room['mode'] == 'ffa' and effective_judge(room, player) is not None
                          and (not valid_judge(d.get('judge')) or d['judge'] != effective_judge(room, player))):
                        reason = '판정 설정을 확인하고 다시 준비해 주세요.'
                    elif d.get('ready') is not True and d.get('ready') is not False: reason = 'Invalid ready flag'
                    accepted = not reason
                    if accepted: player['ready'] = d['ready'] is True
                    print(f"[PVP READY] room={room['code']} player={name} accepted={accepted} ready={player['ready'] if player else False} revision={revision} reason={reason or 'OK'}", flush=True)
                    await send(ws,dict(op='ready_result',ok=accepted,ready=player['ready'] if player else False,
                                       revision=room['revision'],message=reason or 'Ready state accepted'))
                    if accepted:
                        await update_state(room)
                        await maybe_start(room)
                elif op=='start' and is_host and phase=='lobby' and current_round:
                    if not await maybe_start(room):
                        message = ('팀전은 양 팀 인원이 같아야 시작할 수 있습니다.'
                                   if room['mode'] == 'teams' and not teams_balanced(room['players'])
                                   else 'Select a chart and ready all players (minimum two participants)')
                        await send(ws,dict(op='error',message=message))
                elif op == 'restart_vote' and current_round:
                    humans = [p for p in room['players'] if not p['bot']]
                    if player is None or player['bot'] or phase != 'playing' or player['finished'] or len(humans) < 2:
                        await send(ws, dict(op='restart_vote_result', ok=False, message='Restart voting requires an active match and at least two human players'))
                    elif type(d.get('agree')) is not bool:
                        await send(ws, dict(op='restart_vote_result', ok=False, message='Invalid restart vote'))
                    else:
                        if d['agree']: room['restart_votes'].add(player['slot'])
                        else: room['restart_votes'].discard(player['slot'])
                        print(f"[PVP RESTART] vote room={room['code']} rev={revision} slot={player['slot']} yes={d['agree']} votes={sorted(room['restart_votes'])}", flush=True)
                        await send(ws, dict(op='restart_vote_result', ok=True, message='Vote saved'))
                        if all(p['slot'] in room['restart_votes'] for p in humans):
                            original = room['song']
                            await reset_round(room, song=original, message='Both players agreed to restart; reloading the same chart')
                            await broadcast(room, dict(op='restart_confirmed', revision=room['revision'], song=original))
                        else:
                            await update_state(room)
                elif op in ('score', 'finish') and player and phase=='playing' and current_round and not player['finished']:
                    saved = receive_score(player, d)
                    if op == 'finish':
                        player['finished'] = True
                    if saved or op == 'finish':
                        advance_match(room)
                        await update_state(room)
                elif op=='launch_failed' and player and phase=='playing' and current_round and not player['finished']:
                    if room['mode'] == 'versus':
                        # Retry the SAME randomly chosen chart. Never leave the series in a
                        # lobby with an empty song (manual song choice is forbidden here).
                        room['versus_round_recorded'] = False
                        await reset_round(room, f"{player['nickname']} failed to launch. Retry this chart with F9.", song=versus_play_signature(room['versus_tracks'][room['versus_index']]))
                    else:
                        await reset_round(room, f"{player['nickname']} could not start or complete the native chart. Select it again.")
                elif op in ('next_round', 'reset') and current_round:
                    if room['mode'] == 'versus':
                        await send(ws,dict(op='versus_error',message='Use versus_next / versus_restart'))
                    elif is_host and phase == 'finished':
                        await reset_round(room)
                    else:
                        await send(ws, dict(op='error', message='The host can prepare the next round after the match finishes'))
                elif op=='leave':
                    await detach_room(ws, room, player)
                    room = None
                    player = None
                    await send(ws,dict(op='left',message='Returned to lobby'))
    finally:
        if room and ROOMS.get(room['code']) is room:
            await detach_room(ws, room, player)
    return ws

async def health(request): return web.json_response(dict(service='WJMAX PvP',version=VERSION,build_version=BUILD_VERSION,status='ok',placement_version=PLACEMENT_VERSION,placement_final_policy='keep_11',placement_retroactive=True,profiles_version=PROFILES_VERSION,transport='websocket',rooms=len(ROOMS),account_backend='configured' if AUTH_ON else 'not_configured'))
app=web.Application()
app.router.add_get('/',health)
app.router.add_get('/health',health)
app.router.add_get('/ws',websocket)
if __name__=='__main__':
    web.run_app(app,host='0.0.0.0',port=int(os.environ.get('PORT','10000')))
