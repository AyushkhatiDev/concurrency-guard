"""Measure project-graph construction for repeated imports in sibling modules."""
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from timeit import repeat

from concurrency_guard.project_graph import ProjectSymbolGraph


def main() -> None:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        helper = root / "helper.py"
        helper.write_text("def helper(): pass\n")
        paths = [helper]
        for index in range(100):
            path = root / f"consumer_{index}.py"
            path.write_text("from helper import helper\n")
            paths.append(path)
        timings = repeat(lambda: ProjectSymbolGraph.build(paths, roots=[root]), number=1, repeat=5)
        print(f"101-module graph, median of five builds: {median(timings):.3f} seconds")


if __name__ == "__main__":
    main()
