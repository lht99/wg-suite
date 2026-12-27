"""What the web page does by itself now and then: lock devices whose last day is over, make the backup of the day, forget
old lines of the journal, and say when two computers seem to share one configuration."""
from contextlib import closing
import sqlite3
import subprocess
import time

import daily_backup
import device_limit
from modules.gateway_db import db

DAYS, USUAL = (7, 30, 180), 180  # How long the journal is kept.
HOUR = 3600


def log_days(data):
    return data['log_days'] if data.get('log_days') in DAYS else USUAL


def forget(days, part=5000):
    """Delete old lines of the journal, in small steps so that nobody waits for the database. Returns how many."""
    total, before = 0, int(time.time()) - days * 86400
    while True:
        with closing(db()) as con, con:
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_api_audit'").fetchone():
                return total
            count = con.execute('DELETE FROM admin_api_audit WHERE id IN (SELECT id FROM admin_api_audit WHERE ts<? LIMIT ?)', (before, part)).rowcount
        total += count
        if count < part:
            return total


class Care:
    def __init__(self, tell, audit, clock=time.monotonic):
        self.tell, self.audit, self.clock = tell, audit, clock
        self.trimmed, self.tried, self.shared, self.problem = None, None, set(), ''

    def due(self, moment, every):
        return moment is None or self.clock() - moment >= every

    def round(self, data, status):
        """One look at everything. A problem in one part does not stop the others."""
        for part in (lambda: self.limits(data), lambda: self.backup(data), lambda: self.journal(data), lambda: self.twins(status)):
            try:
                part()
            except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as exc:
                print('CARE ERROR', type(exc).__name__, flush=True)

    def limits(self, data):
        for ip in device_limit.enforce(data):
            self.audit('peer_paused', ip, {'text': 'Thiết bị %s đã hết hạn dùng nên được tạm khóa' % ip})

    def backup(self, data):
        if not daily_backup.due(data) or not self.due(self.tried, HOUR):
            return
        self.tried = self.clock()
        try:
            path = daily_backup.make(data)
        except Exception as exc:
            text = 'Chưa tự sao lưu được (%s). Kiểm tra dung lượng trống của VPS.' % type(exc).__name__
            if text != self.problem:
                self.tell('LỖI: ' + text)
            self.problem = text
            return
        self.problem, self.tried = '', None
        self.tell('Đã tự sao lưu: ' + path.name)

    def journal(self, data):
        if self.due(self.trimmed, HOUR):
            self.trimmed = self.clock()
            count = forget(log_days(data))
            if count:
                print('Đã xóa %d dòng nhật ký cũ hơn %d ngày' % (count, log_days(data)), flush=True)

    def twins(self, status):
        found = status.get('shared') or {}
        for key in found.keys() - self.shared:
            self.audit('web_action', found[key], {'text': 'CẢNH BÁO: có thể hai máy đang dùng chung config của %s, nên giành kết nối của nhau. Tạo config riêng cho từng máy.' % found[key]})
        self.shared = set(found)
