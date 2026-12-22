"""Check reachability and dispatch against concrete Python loop behavior."""
from textwrap import dedent, indent

from concurrency_guard.scanner.ast_rules import scan_source_code


def runner(body: str) -> bool:
    code = "import asyncio\nasync def job(flag):\n" + indent(dedent(body), "    ")
    return any(f.rule_id == "CG-037" for f in scan_source_code(code))


def test_enumerate_empty_text() -> None:
    assert not runner("""
        import itertools
        for v in enumerate(""): asyncio.run(work())
        """)


def test_reverse_empty_bytes() -> None:
    assert not runner("""
        for v in reversed(b""): asyncio.run(work())
        """)


def test_zip_empty_byte_pool() -> None:
    assert not runner("""
        import itertools
        for v in zip(range(3),b""): asyncio.run(work())
        """)


def test_empty_strict_prefix() -> None:
    assert not runner("""
        import itertools
        for v in zip("",[1],strict=True): asyncio.run(work())
        """)


def test_strict_zip_preserves_exception_path() -> None:
    assert runner("""
        try:
            for v in zip("",[1],strict=True): pass
        except ValueError: asyncio.run(work())
        """)


def test_empty_constructor() -> None:
    assert not runner("""
        import itertools
        for v in list(): asyncio.run(work())
        """)


def test_constructor_rebinding() -> None:
    assert runner("""
        list=vendor
        for v in list(): asyncio.run(work())
        """)


def test_empty_sorted() -> None:
    assert not runner("""
        import itertools
        for v in sorted(range(0)): asyncio.run(work())
        """)


def test_iter_sentinel_is_unknown() -> None:
    assert runner("""
        for v in iter(read, b""): asyncio.run(work())
        """)


def test_empty_cycle() -> None:
    assert not runner("""
        import itertools
        for v in itertools.cycle([]): asyncio.run(work())
        """)


def test_empty_cycle_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.cycle([1]): asyncio.run(work())
        """)


def test_empty_accumulation() -> None:
    assert not runner("""
        import itertools
        for v in itertools.accumulate([]): asyncio.run(work())
        """)


def test_empty_accumulation_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.accumulate([],initial=0): asyncio.run(work())
        """)


def test_empty_longest_zip() -> None:
    assert not runner("""
        import itertools
        for v in itertools.zip_longest([],b"",fillvalue=0): asyncio.run(work())
        """)


def test_empty_longest_zip_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.zip_longest([],range(1)): asyncio.run(work())
        """)


def test_empty_compression_pool() -> None:
    assert not runner("""
        import itertools
        for v in itertools.compress([], [True]): asyncio.run(work())
        """)


def test_empty_compression_pool_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.compress([1],[True]): asyncio.run(work())
        """)


def test_false_mask() -> None:
    assert not runner("""
        import itertools
        for v in itertools.compress(["x"],[False]): asyncio.run(work())
        """)


def test_opaque_mask_bit() -> None:
    assert runner("""
        import itertools
        for v in itertools.compress(["x"],[flag]): asyncio.run(work())
        """)


def test_oversized_permutations() -> None:
    assert not runner("""
        import itertools
        for v in itertools.permutations([1],2): asyncio.run(work())
        """)


def test_oversized_permutations_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.permutations([],0): asyncio.run(work())
        """)


def test_oversized_combinations() -> None:
    assert not runner("""
        import itertools
        for v in itertools.combinations("ab",3): asyncio.run(work())
        """)


def test_combination_without_width() -> None:
    assert runner("""
        import itertools
        for v in itertools.combinations("",0): asyncio.run(work())
        """)


def test_replacement_without_pool() -> None:
    assert not runner("""
        import itertools
        for v in itertools.combinations_with_replacement([],1): asyncio.run(work())
        """)


def test_replacement_without_pool_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.combinations_with_replacement([1],4): asyncio.run(work())
        """)


def test_empty_groupby() -> None:
    assert not runner("""
        import itertools
        for v in itertools.groupby(""): asyncio.run(work())
        """)


def test_empty_groupby_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.groupby("aa"): asyncio.run(work())
        """)


def test_empty_predicate_inputs() -> None:
    assert not runner("""
        import itertools
        for v in itertools.dropwhile(pred,[]): asyncio.run(work())
        """)


def test_empty_predicate_inputs_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.filterfalse(pred,[1]): asyncio.run(work())
        """)


def test_shortest_map_input() -> None:
    assert not runner("""
        import itertools
        for v in map(fn,[1],[]): asyncio.run(work())
        """)


def test_filter_empty_bytes() -> None:
    assert not runner("""
        for v in filter(None,b""): asyncio.run(work())
        """)


def test_shadowed_map() -> None:
    assert runner("""
        map=vendor
        for v in map(fn,[]): asyncio.run(work())
        """)


def test_exhausted_slice() -> None:
    assert not runner("""
        import itertools
        for v in [1,2][2:]: asyncio.run(work())
        """)


def test_negative_stride_empty() -> None:
    assert not runner("""
        for v in "abc"[0:2:-1]: asyncio.run(work())
        """)


def test_chained_slice_nonempty() -> None:
    assert runner("""
        for v in "abc"[::-1][1:]: asyncio.run(work())
        """)


def test_unknown_slice_preserves_body() -> None:
    assert runner("""
        for v in [1][flag:]: asyncio.run(work())
        """)


def test_strict_mismatch_after_slice() -> None:
    assert not runner("""
        for v in zip("abc"[1:], [1], strict=True): pass
        asyncio.run(work())
        """)


def test_reverse_selector_slice() -> None:
    assert runner("""
        for key in ["run","sleep"][::-1]: pass
        getattr(asyncio,key)(work())
        """)


def test_step_over_unsafe_entry() -> None:
    assert not runner("""
        for key in ["sleep","run","sleep"][::2]: pass
        getattr(asyncio,key)(work())
        """)


def test_slice_alias_snapshot() -> None:
    assert runner("""
        name="run"
        for key in ["sleep", name][1:]: name="sleep"
        getattr(asyncio,key)(work())
        """)


def test_sliced_bytes_guard() -> None:
    assert runner("""
        key="sleep"
        for x in b"ab"[1:]:
            if x==98: key="run"
        getattr(asyncio,key)(work())
        """)


def test_signed_slice() -> None:
    assert runner("""
        key="sleep"
        for x in [-2, 2][0:1]:
            if x==-2: key="run"
        getattr(asyncio,key)(work())
        """)


def test_enumerate_text() -> None:
    assert runner("""
        key="sleep"
        for i,c in enumerate("abc", start=2):
            if i==4: key="run"
        getattr(asyncio,key)(work())
        """)


def test_enumerate_signed_start() -> None:
    assert runner("""
        key="sleep"
        for i,c in enumerate(b"a",-1):
            if i==-1 and c==97: key="run"
        getattr(asyncio,key)(work())
        """)


def test_enumerate_alias_snapshot() -> None:
    assert runner("""
        a="run"
        for i,key in enumerate(["sleep",a]): a="sleep"
        getattr(asyncio,key)(work())
        """)


def test_enumerate_reused_binding() -> None:
    assert runner("""
        for key,key in enumerate(["run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_mixed_zip() -> None:
    assert runner("""
        for i,key in zip(range(2),["sleep","run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_zip_stops_with_shorter_range() -> None:
    assert not runner("""
        for i,key in zip(range(1),["sleep","run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_zip_strict_equal_mixed() -> None:
    assert runner("""
        for i,key in zip("ab",["sleep","run"],strict=True): pass
        getattr(asyncio,key)(work())
        """)


def test_zip_strict_false_uses_prefix() -> None:
    assert runner("""
        for i,key in zip("ab",["run"],strict=False): pass
        getattr(asyncio,key)(work())
        """)


def test_zip_ignores_unvisited_huge_tail() -> None:
    assert runner("""
        for i,key in zip(range(10**3),["run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_reverse_bytes() -> None:
    assert runner("""
        key="sleep"
        for i in reversed(b"ab"): pass
        if i==97: key="run"
        getattr(asyncio,key)(work())
        """)


def test_reverse_sliced_pool() -> None:
    assert runner("""
        for key in reversed(["skip","run","sleep"][1:]): pass
        getattr(asyncio,key)(work())
        """)


def test_triple_zip() -> None:
    assert runner("""
        for a,b,key in zip(range(2),"xy",["sleep","run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_singleton_zip_unpacking() -> None:
    assert runner("""
        for key, in zip(["run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_repeated_zip_target_last_write() -> None:
    assert not runner("""
        for key,num,key in zip(["run"],[0],["sleep"]): pass
        getattr(asyncio,key)(work())
        """)


def test_triple_zip_strict_mismatch() -> None:
    assert not runner("""
        for a,b,key in zip("a","bb",["run"],strict=True): pass
        getattr(asyncio,key)(work())
        """)


def test_unresolved_zip_member() -> None:
    assert not runner("""
        for a,b,key in zip(flag,"a",["run"]): pass
        getattr(asyncio,key)(work())
        """)


def test_identifier_guard() -> None:
    assert runner("""
        key="run" if flag else "not-valid"
        if not key.isidentifier(): return
        getattr(asyncio,key)(work())
        """)


def test_digits_guard() -> None:
    assert runner("""
        key="run" if flag else "123"
        if key.isdigit(): return
        getattr(asyncio,key)(work())
        """)


def test_decimal_guard() -> None:
    assert runner("""
        key="run" if flag else "١٢"
        if key.isdecimal(): return
        getattr(asyncio,key)(work())
        """)


def test_numeric_guard() -> None:
    assert runner("""
        key="run" if flag else "½"
        if key.isnumeric(): return
        getattr(asyncio,key)(work())
        """)


def test_whitespace_guard() -> None:
    assert runner("""
        key="run" if flag else "  "
        if key.isspace(): return
        getattr(asyncio,key)(work())
        """)


def test_uppercase_guard() -> None:
    assert runner("""
        key="run" if flag else "RUN"
        if key.isupper(): return
        getattr(asyncio,key)(work())
        """)


def test_titlecase_guard() -> None:
    assert runner("""
        key="run" if flag else "Run"
        if key.istitle(): return
        getattr(asyncio,key)(work())
        """)


def test_alphabetic_guard() -> None:
    assert runner("""
        key="run" if flag else "run1"
        if not key.isalpha(): return
        getattr(asyncio,key)(work())
        """)


def test_alphanumeric_guard() -> None:
    assert runner("""
        key="run" if flag else "run-"
        if not key.isalnum(): return
        getattr(asyncio,key)(work())
        """)


def test_ascii_guard() -> None:
    assert runner("""
        key="run" if flag else "ß"
        if not key.isascii(): return
        getattr(asyncio,key)(work())
        """)


def test_lowercase_guard() -> None:
    assert runner("""
        key="run" if flag else "RUN"
        if not key.islower(): return
        getattr(asyncio,key)(work())
        """)


def test_printable_guard() -> None:
    assert runner("""
        key="run" if flag else "\t"
        if not key.isprintable(): return
        getattr(asyncio,key)(work())
        """)


def test_predicate_mixed_targets() -> None:
    assert not runner("""
        key="run" if flag else "sleep"
        if not key.isalpha(): return
        getattr(asyncio,key)(work())
        """)


def test_predicate_unknown_receiver() -> None:
    assert not runner("""
        key="run" if flag else vendor()
        if not key.isidentifier(): return
        getattr(asyncio,key)(work())
        """)


def test_compression_order() -> None:
    assert runner("""
        import itertools
        for key in itertools.compress(["run","sleep"],[1,0]): pass
        getattr(asyncio,key)(work())
        """)


def test_compressed_unknown_mask() -> None:
    assert not runner("""
        import itertools
        key="sleep"
        for key in itertools.compress(["run"],[flag]): pass
        getattr(asyncio,key)(work())
        """)


def test_compress_shorter_mask() -> None:
    assert runner("""
        from itertools import compress
        for key in compress(["run","sleep"],b"\x01"): pass
        getattr(asyncio,key)(work())
        """)


def test_compress_range_stream() -> None:
    assert runner("""
        import itertools
        key="sleep"
        for v in itertools.compress(range(10**3),range(10**3)):
            if v==999: key="run"
        getattr(asyncio,key)(work())
        """)


def test_compress_budget_stops_before_large_mask() -> None:
    assert not runner("""
        import itertools
        key="sleep"
        for v in itertools.compress(range(10000000000),range(10000000000)):
            key="run"
        getattr(asyncio,key)(work())
        """)


def test_empty_flattened_chain() -> None:
    assert not runner("""
        import itertools
        for v in itertools.chain.from_iterable([[],[]]): asyncio.run(work())
        """)


def test_empty_flattened_chain_retains_live_case() -> None:
    assert runner("""
        import itertools
        for v in itertools.chain.from_iterable([[],[1]]): asyncio.run(work())
        """)


def test_flatten_alias() -> None:
    assert runner("""
        from itertools import chain as seq
        for key in seq.from_iterable([["sleep"],[],["run"]]): pass
        getattr(asyncio,key)(work())
        """)


def test_flatten_unknown_tail() -> None:
    assert not runner("""
        import itertools
        for key in itertools.chain.from_iterable([["run"],flag]): pass
        getattr(asyncio,key)(work())
        """)


def test_flatten_shadowed_chain() -> None:
    assert not runner("""
        from itertools import chain
        chain=vendor
        for key in chain.from_iterable([["run"]]): pass
        getattr(asyncio,key)(work())
        """)
