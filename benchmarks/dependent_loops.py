"""Run with each installed version to compare time and detection together."""
from statistics import median
from textwrap import indent
from time import perf_counter

from concurrency_guard import __version__
from concurrency_guard.scanner.ast_rules import scan_source_code

CASES = {
    "small": 'for i in range(100):\n    if i==3: key="run"',
    "fallback": 'for i in range(1000):\n    if i%7==5: key="run"',
    "safe": 'for i in range(520):\n    for j in range(i):\n        if i+j==1038: key="run"',
    "weighted": 'n=0\nfor i in range(200000): n+=2*i+1\nkey="run" if n==40000000000 else "sleep"',
    "triangle": 'for i in range(520):\n    for j in range(i):\n        if i+j==1037: key="run"',
}


def main() -> None:
    print(__version__)
    for label, body in CASES.items():
        source = 'import asyncio\nasync def f():\n    key="sleep"\n' + indent(body, "    ")
        source += "\n    getattr(asyncio,key)(work())\n"
        times = []
        hits = []
        for _ in range(3):
            start = perf_counter()
            results = scan_source_code(source)
            times.append(1000 * (perf_counter() - start))
            hits.append(sum(f.rule_id == "CG-037" for f in results))
        print(f"{label} median {median(times):.3f} ms, CG-037 counts {hits}")


if __name__ == "__main__":
    main()
