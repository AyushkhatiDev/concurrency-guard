import asyncio


async def cguard_prod_probe() -> None:
    try:
        await asyncio.sleep(0)
    except BaseException:
        pass
