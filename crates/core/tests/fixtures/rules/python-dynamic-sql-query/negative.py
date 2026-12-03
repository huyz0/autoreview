import asyncpg


async def query(dsn, value):
    connection = await asyncpg.connect(dsn)
    await connection.fetch("SELECT id FROM items WHERE label = $1", f"{value}")
