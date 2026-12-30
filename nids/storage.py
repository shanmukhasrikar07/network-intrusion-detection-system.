import sqlite3


class Storage:
    def __init__(self, path="nids.db"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT,"
                        "t REAL, type TEXT, severity TEXT, src TEXT, dst TEXT, detail TEXT)")
        self.db.commit()

    def add(self, *row):
        self.db.execute("INSERT INTO alerts(t,type,severity,src,dst,detail) VALUES(?,?,?,?,?,?)", row)
        self.db.commit()

    def all(self):
        return self.db.execute("SELECT t,type,severity,src,dst,detail FROM alerts ORDER BY id DESC").fetchall()

    def clear(self):
        self.db.execute("DELETE FROM alerts")
        self.db.commit()
