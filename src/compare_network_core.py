# -*- coding: utf-8 -*-
"""独立补丁所需的最小 Capstone 导出；原版文件已在构建期预提取。"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

__all__ = ("Cs", "CS_ARCH_X86", "CS_MODE_32", "X86_OP_IMM", "X86_OP_MEM")
