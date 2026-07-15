import discord
from discord.ext import commands
import sqlite3

intents = discord.Intents.default()
intents.message_content = True
intents.members = True
bot = commands.Bot(command_prefix='!', intents=intents)

DB_PATH = 'security.db'

@bot.event
async def on_ready():
    print(f'{bot.user}としてログインしました。')

@bot.command()
async def auth(ctx):
    """認証リンク送信"""
    # 実際の本番環境のURL（例: https://auth.yourdomain.com/auth）
    auth_url = "https://yourdomain.com/auth" 
    
    embed = discord.Embed(
        title="🔐 サーバー認証",
        description="以下のリンクをクリックして認証を行ってください。",
        color=discord.Color.blue()
    )
    embed.add_field(
        name="🔑 認証方法",
        value=f"[こちらをクリックして認証する]({auth_url})",
        inline=False
    )
    embed.add_field(
        name="📋 収集情報",
        value="• Discordアカウント情報 (ID、ユーザー名)\n• IPアドレス（スパム・Altアカウント対策",
        inline=False
    )
    embed.add_field(
        name="🛡️ プライバシー",
        value="[プライバシーポリシー](https://yourdomain.com/privacy) に基づき、情報は安全に管理されます。",
        inline=False
    )
    embed.set_footer(text="認証により、サーバーのセキュリティ向上に協力していただきます。")
    
    await ctx.send(embed=embed)

@bot.command()
@commands.has_permissions(administrator=True)
async def check_ip(ctx, user_id: str):
    """ユーザーのIP確認"""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT ip_address, status, authenticated_at FROM authenticated_users WHERE user_id = ?', (user_id,))
    result = c.fetchone()
    conn.close()
    
    if result:
        await ctx.send(f"**ユーザーID:** {user_id}\n**IP:** {result[0]}\n**ステータス:** {result[1]}\n**認証日時:** {result[2]}")
    else:
        await ctx.send("❌ ユーザーがデータベースに見つかりません。")

@bot.command()
@commands.has_permissions(administrator=True)
async def flagged_users(ctx):
    """フラグ付きユーザー一覧"""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT user_id, username, ip_address, authenticated_at FROM authenticated_users WHERE status = "flagged"')
    results = c.fetchall()
    conn.close()
    
    if results:
        msg = "⚠️ **フラグ付きユーザー（Altアカウントの疑い）:**\n"
        for r in results:
            msg += f"- **{r[1]}** (ID: `{r[0]}`, IP: `{r[2]}`, 日時: {r[3]})\n"
        await ctx.send(msg)
    else:
        await ctx.send("✅ 現在フラグ付きのユーザーはいません。")

# 権限エラーなどのハンドリング
@check_ip.error
@flagged_users.error
async def admin_command_error(ctx, error):
    if isinstance(error, commands.MissingPermissions):
        await ctx.send("❌ このコマンドを実行する権限（管理者権限）がありません。")

bot.run('M7C3nEoKkOd3ScRgpKU5jf4Sfu6G_8_O')