import asyncpg


async def query(dsn, relation):
    connection = await asyncpg.connect(dsn)
    await connection.fetch("SELECT id FROM " + relation)
