"""Compare end-to-end async scan cost across branch counts and shared-session outcomes."""
from functools import partial
from statistics import median
from timeit import repeat

from concurrency_guard.scanner.ast_rules import scan_source_code


def program(branches: int) -> str:
    lines = ["async def job(db: AsyncSession):", "    alias = db"]
    for i in range(branches):
        lines.append(f"    if flag_{i}: alias = other_{i}")
    lines.append("    await asyncio.gather(read(alias), write(db))")
    return "\n".join(lines)


def main() -> None:
    for branches in (0, 4, 16, 64):
        source = program(branches)
        timings = repeat(partial(scan_source_code, source), number=5, repeat=5)
        findings = sum(f.rule_id == "CG-031" for f in scan_source_code(source))
        print(f"{branches} branches: {median(timings) * 200:.3f} ms/scan, {findings} CG-031")


if __name__ == "__main__":
    main()
