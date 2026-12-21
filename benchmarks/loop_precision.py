"""Run with each installed version to compare time and detection together."""
from statistics import median
from textwrap import indent
from time import perf_counter

from concurrency_guard import __version__
from concurrency_guard.scanner.ast_rules import scan_source_code

CASES = {
    "small": 'for i in range(100):\n    if i==3: key="run"',
    "fallback": 'for i in range(1000):\n    if i%7==5: key="run"',
    "empty": 'import itertools\nfor i in itertools.islice(range(8),0): key="run"',
    "squares": 'n=0\nfor i in range(1000000): n+=i*i\nkey="run" if n==333332833333500000 else "sleep"',
    "prefix": 'x=0\ny=0\nfor i in range(1000000):\n    x+=1\n    y+=x\nkey="run" if y==500000500000 else "sleep"',
    "nested": 'n=0\nfor i in range(750):\n    for j in range(i): n+=i*i*j\nkey="run" if n>0 else "sleep"',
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
