from __future__ import annotations


import pytest

from simpl_compiler.splus_ush import UshError, parse_ush


def test_a_ush_without_a_symbol_block_is_refused() -> None:
    with pytest.raises(UshError):
        parse_ush(b"[BEGIN]\r\n  Version=1\r\n[END]\r\n")


def test_a_second_symbol_block_is_refused_not_merged() -> None:
    data = (
        b"[BEGIN]\r\n"
        b"ObjTp=Symbol\r\n"
        b"Name=fresh\r\n"
        b"InputCue1=[~UNUSED~]\r\n"
        b"[END]\r\n"
        b"[BEGIN]\r\n"
        b"ObjTp=Symbol\r\n"
        b"Name=stale\r\n"
        b"InputCue2=leftover_pin\r\n"
        b"[END]\r\n"
    )
    with pytest.raises(UshError, match="more than one ObjTp=Symbol block"):
        parse_ush(data)


def test_a_duplicate_field_inside_one_symbol_block_is_refused() -> None:
    data = (
        b"[BEGIN]\r\n"
        b"ObjTp=Symbol\r\n"
        b"Name=p\r\n"
        b"InputCue1=real\r\n"
        b"InputCue1=[~UNUSED~]\r\n"
        b"[END]\r\n"
    )
    with pytest.raises(UshError, match="duplicate field 'InputCue1'"):
        parse_ush(data)


def test_a_corrupted_reserved_param_cue_is_refused() -> None:
    data = (
        b"[BEGIN]\r\n"
        b"ObjTp=Symbol\r\n"
        b"Name=p\r\n"
        b"ParamCue1=NotTheReferenceName\r\n"
        b"InputCue1=real\r\n"
        b"[END]\r\n"
    )
    with pytest.raises(UshError, match="ParamCue1 is 'NotTheReferenceName'"):
        parse_ush(data)
