import sqlite3, os, time
base = os.path.join(os.environ["LOCALAPPDATA"], "SafeVault")
c = sqlite3.connect(os.path.join(base, "safevault.db"))
t = lambda x: time.strftime("%H:%M:%S", time.localtime(x))
for sid, s, e in c.execute("select id, started_ts, ended_ts from sessions"):
    ne = c.execute("select count(*) from events where session_id=?", (sid,)).fetchone()[0]
    nw, mx = c.execute("select count(*), max(score) from windows where session_id=?", (sid,)).fetchone()
    na = c.execute("select count(*) from alerts where session_id=?", (sid,)).fetchone()[0]
    print(f"session {sid}: {t(s)} -> {t(e) if e else 'open'}  events={ne} windows={nw} maxscore={mx} alerts={na}")
last = c.execute("select max(id) from sessions").fetchone()[0]
print("EVENTS PER SECOND (latest session, top 8):")
for sec, n in c.execute("select cast(ts as int), count(*) from events where session_id=? group by 1 order by 2 desc limit 8", (last,)):
    print(" ", t(sec), n)
print("EVENT TYPES (latest session):")
for typ, n in c.execute("select event_type, count(*) from events where session_id=? group by 1", (last,)):
    print(" ", typ, n)
print("WINDOW ROWS (latest session, first 15):")
for ts, n, u, sc in c.execute("select ts, n_events, unique_files, score from windows where session_id=? order by ts limit 15", (last,)):
    print(" ", t(ts), "events", n, "unique", u, "score", round(sc, 1))