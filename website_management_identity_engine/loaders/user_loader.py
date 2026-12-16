# -*- coding: utf-8 -*-
"""身份管理模块的 DataLoader 层。

使用 ``SafeDataLoader`` 实现批量加载，防止 N+1 查询。
由 ``queries/`` 层与 ``types/`` 字段 resolver 调用，
委托 ``models/`` 批量查询。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

try:
    from silvaengine_definitions import SafeDataLoader
except ImportError:  # 测试环境回退

    class SafeDataLoader:  # type: ignore
        """测试环境回退的 SafeDataLoader 基类。"""

        def __init__(self, **kwargs: Any) -> None:
            self._batch_load_fn = None

        def batch_load_fn(self, keys: List[str]) -> Any:
            return [None] * len(keys)

        def load(self, key: str) -> Any:
            return None

from ..models.user import UserRepository


# ---------------------------------------------------------------------------
# Loader 类
# ---------------------------------------------------------------------------


class UserLoader(SafeDataLoader):
    """用户批量加载器，防止 N+1 查询。"""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._cache: Dict[str, Any] = {}

    def batch_load_fn(self, keys: List[str]) -> List[Optional[Dict[str, Any]]]:
        """单次 SQL 批量加载（``WHERE id = ANY(:ids)``）。"""
        if not keys:
            return []
        id_to_row = UserRepository.find_by_ids(keys)
        return [id_to_row.get(str(k)) for k in keys]

    def load(self, key: str) -> Optional[Dict[str, Any]]:
        if key in self._cache:
            return self._cache[key]
        results = self.batch_load_fn([key])
        result = results[0] if results else None
        self._cache[key] = result
        return result


# ---------------------------------------------------------------------------
# get_*_loader 辅助函数（在 info.context 中缓存）
# ---------------------------------------------------------------------------


def get_user_loader(info: Any) -> UserLoader:
    """从 ``info.context`` 获取或创建 UserLoader 实例。"""
    if "user_loader" not in info.context:
        info.context["user_loader"] = UserLoader()
    return info.context["user_loader"]
