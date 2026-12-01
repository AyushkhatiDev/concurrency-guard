import asyncio


async def fetch_item() -> None:
    try:
        await asyncio.sleep(0.1)
    except BaseException:
        pass
