"""Offline examples cannot expand workspace access or disclose values."""
import json
from pathlib import Path

import pytest

from concurrency_guard.config import CGuardConfig
from concurrency_guard.scanner.ast_rules import scan_source_code
from concurrency_guard.scenarios import load_examples


def sample(tmp_path: Path, **kwargs: object) -> Path:
    file = tmp_path / "examples.json"
    entry = {"file": "service.py", "function": "Worker.run", **kwargs}
    file.write_text(json.dumps({"version": 1, "inputs": [entry]}))
    return file


@pytest.mark.parametrize("value", [[], ["a"] * 33, ["a" * 129], [{}], [[]], [float("inf")], "private"])
def test_invalid_values(tmp_path: Path, value: object) -> None:
    with pytest.raises(ValueError, match="Invalid runtime") as err:
        load_examples(sample(tmp_path, parameters={"key": value}), tmp_path)
    assert "private" not in str(err.value)


@pytest.mark.parametrize("path", ["../other.py", "/other.py", "", 42])
def test_invalid_path(tmp_path: Path, path: object) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, file=path), tmp_path)


def test_symlink_boundary(tmp_path: Path) -> None:
    (tmp_path / "outside").symlink_to(tmp_path.parent, target_is_directory=True)
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, file="outside/file.py"), tmp_path)


@pytest.mark.parametrize("local", [
    {"line": 0, "name": "key", "values": ["run"]},
    {"line": True, "name": "key", "values": ["run"]},
    {"line": 2, "name": "key()", "values": ["run"]},
    {"line": 1, "name": "key", "values": []},
])
def test_local_validation(tmp_path: Path, local: object) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, locals=[local]), tmp_path)


def test_cache_partition(tmp_path: Path) -> None:
    cfg = CGuardConfig()
    standard = cfg.deterministic_hash()
    cfg.review_dispatch = True
    review = cfg.deterministic_hash()
    cfg.runtime_examples = load_examples(sample(tmp_path, cli={"key": ["private"]}), tmp_path)
    assert "private" not in repr(cfg)
    assert len({standard, review, cfg.deterministic_hash()}) == 3


@pytest.mark.parametrize("targets", [[], ["unknown.call"], [False], ["asyncio.run"] * 33])
def test_bad_mutation(tmp_path: Path, targets: object) -> None:
    entry = {"name": "d", "line": 3, "key": "go", "targets": targets}
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, mutations=[entry]), tmp_path)


@pytest.mark.parametrize(("line", "expected"), [(4, True), (2, False)])
def test_mutation_match(tmp_path: Path, line: int, expected: bool) -> None:
    item = {"name": "d", "line": line, "key": "go", "targets": ["asyncio.run"]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, mutations=[item]), tmp_path))
    source = 'class Worker:\n    async def run(self):\n        d={}\n        configure(d)\n        d["go"](work())'
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert bool(results) == expected
    if expected:
        assert results[0].rule_id == "CG-039"
        assert results[0].confidence == "LOW"
        assert [step.line for step in results[0].evidence] == [2, 4, 5]


@pytest.mark.parametrize("name", ["", "get()", "x..read", "x[0]", "a" * 129, None])
def test_invalid_return_name(tmp_path: Path, name: object) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, returns=[{"line": 3, "call": name, "values": ["run"]}]), tmp_path)


def test_conflicting_return_examples(tmp_path: Path) -> None:
    row = {"line": 3, "call": "vendor.select", "values": ["run"]}
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, returns=[row, row]), tmp_path)


def return_rules(tmp_path: Path, expression: str, line: int = 3) -> list[str]:
    entry = {"line": line, "call": "vendor.select", "values": ["run", "sensitive-marker"]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, returns=[entry]), tmp_path))
    source = f"class Worker:\n    async def run(self):\n        getattr(asyncio,{expression})(work())"
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert "sensitive-marker" not in repr(results)
    return [f.rule_id for f in results]


def test_opaque_selector(tmp_path: Path) -> None:
    assert return_rules(tmp_path, "vendor.select()") == ["CG-039"]


def test_return_site_identity(tmp_path: Path) -> None:
    assert not return_rules(tmp_path, "vendor.select()", 4)
    assert not return_rules(tmp_path, "other.select()")
    assert not return_rules(tmp_path, "vendor().select()")


def test_awaited_selector(tmp_path: Path) -> None:
    assert return_rules(tmp_path, "await vendor.select()") == ["CG-039"]


def test_normalized_return(tmp_path: Path) -> None:
    assert return_rules(tmp_path, "vendor.select().strip().lower()") == ["CG-039"]


def test_unrelated_returns_preserve_dispatch_attribution(tmp_path: Path) -> None:
    entry = {"line": 8, "call": "other", "values": ["run"]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, returns=[entry]), tmp_path))
    source = "class Worker:\n    async def run(self,i):\n        [asyncio.run,safe][i](work())"
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert [f.rule_id for f in results] == ["CG-038"]


@pytest.mark.parametrize("column", [0, -1, True, "2", None, 2.5])
def test_bad_return_column(tmp_path: Path, column: object) -> None:
    row = {"line": 3, "column": column, "call": "vendor.pick", "values": ["run"]}
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, returns=[row]), tmp_path)


def test_distinct_return_columns(tmp_path: Path) -> None:
    line = "        getattr(asyncio,v.pick())(work()); getattr(asyncio,v.pick())(work())"
    sites = [{"line": 3, "column": col + 1, "call": "v.pick", "values": [value]}
             for col, value in [(line.index("v.pick"), "sleep"), (line.rindex("v.pick"), "run")]]
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, returns=sites), tmp_path))
    source = f"class Worker:\n    async def run(self):\n{line}"
    finding, = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert finding.rule_id == "CG-039"
    assert finding.evidence[-1].column == line.rindex("getattr")


@pytest.mark.parametrize("reverse", [True, False])
def test_overlapping_return_sites(tmp_path: Path, reverse: bool) -> None:
    entry = {"line": 3, "call": "vendor.select", "values": ["run"]}
    sites = [entry, {**entry, "column": 7}]
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, returns=sites[::-1] if reverse else sites), tmp_path)


@pytest.mark.parametrize("offset", [0, 1])
def test_local_column_utf8(tmp_path: Path, offset: int) -> None:
    line = '        label="é"; getattr(asyncio,key)(work())'
    item = {"name": "key", "line": 3, "column": line.encode().index(b"key") + 1 + offset, "values": ["run"]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, locals=[item]), tmp_path))
    source = f"class Worker:\n    async def run(self):\n{line}"
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert bool(results) == (offset == 0)


@pytest.mark.parametrize("column", [9, 10])
def test_mutation_column(tmp_path: Path, column: int) -> None:
    item = {"name": "d", "line": 4, "column": column, "key": "go", "targets": ["asyncio.run"]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, mutations=[item]), tmp_path))
    source = 'class Worker:\n    async def run(self):\n        d={}\n        configure(d)\n        d["go"](work())'
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert bool(results) == (column == 9)


@pytest.mark.parametrize(("slot", "expected"), [(-1, ["CG-039"]), (0, []), (3, [])])
def test_runtime_position(tmp_path: Path, slot: int, expected: list[str]) -> None:
    example = {"line": 3, "call": "vendor.position", "values": [slot]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, returns=[example]), tmp_path))
    source = "class Worker:\n    async def run(self):\n        [safe,asyncio.run][await vendor.position()](work())"
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert [f.rule_id for f in results] == expected


@pytest.mark.parametrize(("size", "expected"), [(4, ["CG-039"]), (0, []), (2, []), ("4", [])])
def test_return_bound(tmp_path: Path, size: object, expected: list[str]) -> None:
    entry = {"line": 4, "call": "vendor.size", "values": [size]}
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, returns=[entry]), tmp_path))
    source = """class Worker:
    async def run(self):
        key="sleep"
        for i in range(await vendor.size()):
            if i==3: key="run"
        getattr(asyncio,key)(work())"""
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert [f.rule_id for f in results] == expected


@pytest.mark.parametrize(("size", "expected"), [(6, ["CG-039"]), (3, [])])
def test_request_loop_size(tmp_path: Path, size: int, expected: list[str]) -> None:
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, request={"count": [size]}), tmp_path))
    source = """class Worker:
    async def run(self):
        key="sleep"
        for i in range(request.count):
            if i==4: key="run"
        getattr(asyncio,key)(work())"""
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    assert [f.rule_id for f in results] == expected


@pytest.mark.parametrize("cases", [[], None, [None], [{}], [{"file": "app.py"}], [{"scenarios": []}],
                                    [{"parameters": {"k": [1]}}] * 17])
def test_bad_scenario_shape(tmp_path: Path, cases: object) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, scenarios=cases), tmp_path)


def test_reject_blended_scenarios(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_examples(sample(tmp_path, parameters={"n": [1]}, scenarios=[{"parameters": {"n": [2]}}]), tmp_path)


def correlated(tmp_path: Path, pairs: list[tuple[int, int]], cap: int = 524288) -> list[str]:
    scenarios = [{"parameters": {"n": [n], "k": [k]}} for n, k in pairs]
    cfg = CGuardConfig(review_dispatch=True, max_loop_iterations=cap, runtime_examples=load_examples(
        sample(tmp_path, scenarios=scenarios), tmp_path))
    source = """class Worker:
    async def run(self,n,k):
        key="sleep"
        for i in range(n):
            if i==k: key="run"
        getattr(asyncio,key)(work())"""
    return [f.rule_id for f in scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)]


def test_late_scenario(tmp_path: Path) -> None:
    assert correlated(tmp_path, [(1,2), (4,2)]) == ["CG-039"]


def test_no_cross_scenario_pairs(tmp_path: Path) -> None:
    assert not correlated(tmp_path, [(1,2), (4,5)])


def test_many_hits_one_site(tmp_path: Path) -> None:
    assert correlated(tmp_path, [(4,2)] * 16) == ["CG-039"]


def test_scenarios_share_visits(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert not correlated(tmp_path, [(2,5), (2,1)], cap=3)
    assert "Partial dispatch analysis" in caplog.text
    assert correlated(tmp_path, [(2,5), (2,1)], cap=4) == ["CG-039"]


def test_prior_scenario_survives_limit(tmp_path: Path) -> None:
    assert correlated(tmp_path, [(2,1), (2,5)], cap=3) == ["CG-039"]


def test_scenario_fingerprint_privacy(tmp_path: Path) -> None:
    def config(value: str) -> CGuardConfig:
        path = sample(tmp_path, scenarios=[{"environment": {"MODE": [value]}}])
        return CGuardConfig(runtime_examples=load_examples(path, tmp_path))
    original = config("private-case")
    assert "private-case" not in repr(original)
    assert original.deterministic_hash() != config("changed").deterministic_hash()


def profile_keys(tmp_path: Path, expression: str, value: object) -> list[str]:
    cfg = CGuardConfig(review_dispatch=True, runtime_examples=load_examples(
        sample(tmp_path, parameters={"raw": [value]}), tmp_path))
    source = f"class Worker:\n    async def run(self, raw):\n        getattr(asyncio,{expression})(work())"
    return [f.rule_id for f in scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)]


def test_split_selector(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split(":")[-1]', 'task:run') == ["CG-039"]


def test_rsplit_selector(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.rsplit("/",1)[1]', 'api/v1/run') == ["CG-039"]


def test_absent_field(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split(":")[1]', 'run') == []


def test_bad_separator(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split("")[0]', 'run') == []


def test_partition_selector(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.partition(".")[2].lower()', 'asyncio.RUN') == ["CG-039"]


def test_rpartition_absent(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.rpartition(":")[2]', 'run') == ["CG-039"]


def test_replace_selector(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.replace("-", "")', 'r-u-n') == ["CG-039"]


def test_limited_replace(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.replace("-", "", 1)', 'r-u-n') == []


def test_unknown_replacement(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.replace(vendor(), "")', 'run') == []


def converted(tmp_path: Path, raw: object, expr: str = "int(raw)", setup: str = "pass",
              review: bool = True) -> list[str]:
    cfg = CGuardConfig(review_dispatch=review, runtime_examples=load_examples(
        sample(tmp_path, parameters={"raw": [raw]}), tmp_path))
    source = f"""class Worker:
    async def run(self, raw):
        {setup}
        key="sleep"
        for i in range({expr}):
            if i==3: key="run"
        getattr(asyncio,key)(work())"""
    results = scan_source_code(source, filename=str(tmp_path / "service.py"), config=cfg)
    return [f.rule_id for f in results]


def test_decimal_range(tmp_path: Path) -> None:
    assert converted(tmp_path, " +4 ") == ["CG-039"]


def test_negative_stride(tmp_path: Path) -> None:
    assert converted(tmp_path, "-2", "5, 0, int(raw)") == ["CG-039"]


def test_numeric_profile_conversion(tmp_path: Path) -> None:
    assert converted(tmp_path, 4) == ["CG-039"]


def test_malformed_signs(tmp_path: Path) -> None:
    assert converted(tmp_path, "+-4") == []


def test_shadowed_int(tmp_path: Path) -> None:
    assert converted(tmp_path, "5", setup="int=vendor") == []


def test_default_scan_excludes_profiles(tmp_path: Path) -> None:
    assert converted(tmp_path, "5", review=False) == []


def test_split_count(tmp_path: Path) -> None:
    assert converted(tmp_path, "count:5", "int(raw.split(':')[1])") == ["CG-039"]


def test_explicit_base(tmp_path: Path) -> None:
    assert converted(tmp_path, "10", "int(raw, 2)") == []


def test_converted_stop_exclusive(tmp_path: Path) -> None:
    assert converted(tmp_path, "3") == []


def test_strip_chars(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.strip("-.")', '.-run-.') == ["CG-039"]


def test_lstrip_keeps_suffix(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.lstrip("-")', '-run-') == []


def test_rstrip_normalized(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.rstrip().lower()', 'RUN  ') == ["CG-039"]


def test_unknown_strip_characters(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.strip(flag)', 'run') == []


def test_empty_strip_set(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.strip("")', ' run') == []


def test_split_whitespace(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split()[-1]', 'task  run ') == ["CG-039"]


def test_split_unicode_space(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split()[1]', 'cmd\u2003run') == ["CG-039"]


def test_rsplit_one(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.rsplit(None,1)[-1]', 'one two run') == ["CG-039"]


def test_split_preserves_remainder(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split(None,1)[1]', 'cmd run now') == []


def test_blank_fields(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split()[0]', '   ') == []


def test_unknown_split_separator(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.split(flag)[0]', 'run') == []


def test_partition_none(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.partition(None)[0]', 'run') == []


def test_slice_name(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw[4:]', 'cmd:run') == ["CG-039"]


def test_reverse_name(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw[::-1]', 'nur') == ["CG-039"]


def test_stride_name(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw[::2]', 'r.u.n') == ["CG-039"]


def test_unknown_selector_bound(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw[flag:]', 'run') == []


def test_zero_selector_stride(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw[::0]', 'run') == []


def test_trim_then_slice(tmp_path: Path) -> None:
    assert profile_keys(tmp_path, 'raw.strip()[:-1]', ' run! ') == ["CG-039"]
