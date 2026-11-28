import sqlite3, os, time
db = os.path.join(os.environ["LOCALAPPDATA"], "SafeVault", "safevault.db")
c = sqlite3.connect(db)
print("ALERTS:")
for ts, level, score, files, reasons in c.execute(
        "select ts, level, score, files_affected, reasons_json from alerts order by ts"):
    print(time.strftime("%H:%M:%S", time.localtime(ts)), level, score, "files:", files)
    print("   ", reasons)
print("WINDOWS (top 5 by score):")
for ts, level, score, n in c.execute(
        "select ts, level, score, n_events from windows order by score desc limit 5"):
    print(time.strftime("%H:%M:%S", time.localtime(ts)), level, score, "events:", n)