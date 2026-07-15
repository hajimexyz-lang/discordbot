from flask import Flask, request, redirect, session, jsonify
import requests
import sqlite3
import hashlib
import os
from datetime import datetime
from cryptography.fernet import Fernet
from contextlib import closing  # <-- 追加

# ... (中略) ...

@app.route('/callback')
def callback():
    
    # ... (1. CSRF検証、IP取得、2. トークン取得、3. ユーザー情報取得などの前段処理) ...
    
    ip_hash = hash_ip(ip_address)
    timestamp = datetime.now().isoformat()
    
    # 4. DB処理と複数アカウント検知 (堅牢化バージョン)
    status = 'approved'
    
    try:
        # closing を使うことで、ブロックを抜けた際（例外発生時含む）に確実に conn.close() が呼ばれます
        with closing(sqlite3.connect('security.db')) as conn:
            # with conn を使うことで、エラー時は自動 rollback、正常終了時は自動 commit されます
            with conn:
                c = conn.cursor()
                
                # 既存のユーザー確認 & 重複チェック
                c.execute('SELECT user_count FROM ip_tracking WHERE ip_hash = ?', (ip_hash,))
                result = c.fetchone()
                
                c.execute('SELECT ip_hash FROM authenticated_users WHERE user_id = ?', (user_id,))
                existing_user = c.fetchone()
                
                # 同一IPからの別アカウント数を計算
                if result:
                    current_count = result[0]
                    if not existing_user or existing_user[0] != ip_hash:
                        current_count += 1
                        
                    if current_count >= 3:
                        status = 'flagged'
                        c.execute('''UPDATE ip_tracking 
                                     SET flagged = 1, user_count = ?, last_seen = ? 
                                     WHERE ip_hash = ?''', (current_count, timestamp, ip_hash))
                    else:
                        c.execute('''UPDATE ip_tracking 
                                     SET user_count = ?, last_seen = ? 
                                     WHERE ip_hash = ?''', (current_count, timestamp, ip_hash))
                else:
                    c.execute('''INSERT INTO ip_tracking (ip_hash, user_count, last_seen) 
                                 VALUES (?, 1, ?)''', (ip_hash, timestamp))
                
                # メールアドレスの暗号化
                email_encrypted = encrypt_email(email)
                email_hash = hashlib.sha256(email.encode()).hexdigest() if email else ""
                
                # ユーザー情報の保存・更新
                c.execute('''INSERT OR REPLACE INTO authenticated_users
                             (user_id, username, email_encrypted, email_hash, ip_address, ip_hash, authenticated_at, status)
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                          (user_id, username, email_encrypted, email_hash, ip_address, ip_hash, timestamp, status))
                
                # ログの記録
                c.execute('''INSERT INTO auth_logs (user_id, action, ip_address, timestamp) 
                             VALUES (?, ?, ?, ?)''', (user_id, 'authenticated', ip_address, timestamp))
                
                # ※ with conn ブロックの正常終了時に、自動で conn.commit() が実行されます
                
    except sqlite3.Error as e:
        # データベース操作でエラーが発生した場合のハンドリング
        app.logger.error(f"Database error: {e}")
        return "データベース処理中にエラーが発生しました。時間を置いてやり直してください。", 500

    # 5. ロール付与処理 (DB接続が安全にクローズされた後に実行されます)
    if status == 'approved':
        if assign_role(user_id):
            status_msg = "認証が成功し、ロールが付与されました！"
        else:
            status_msg = "認証は成功しましたが、ロールの付与に失敗しました。管理者に連絡してください。"
    else:
        status_msg = "複数アカウント検知システムにより、アカウントがフラグされました。管理者の確認をお待ちください。"
    
    return f"""
    <html>
    <head><meta charset="utf-8"><title>認証結果</title></head>
    <body style="font-family: sans-serif; text-align: center; padding: 50px;">
        <h1>認証結果</h1>
        <p>ようこそ、<strong>{username}</strong>さん</p>
        <p>{status_msg}</p>
        <br>
        <p style="color: gray;">Discordアプリに戻ってください。</p>
    </body>
    </html>
    """