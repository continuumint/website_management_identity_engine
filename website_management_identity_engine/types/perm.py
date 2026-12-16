# -*- coding: utf-8 -*-
"""Graphene types of the platform role: ``RoleType``, its Relay connection and filter.

The project has one role, ``platform:super_admin`` (plan §5). The type carries
the columns of ``tenant_perm_role`` that describe a role; the role inheritance,
tenant ownership and user-domain columns of the reference belong to role
features this project does not have.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import graphene
from silvaengine_utility.pagination import PageInfoType


class RoleType(graphene.ObjectType):
    id = graphene.ID(required=True)
    code = graphene.String(required=True)
    name = graphene.String(required=True)
    description = graphene.String()
    is_preset = graphene.Boolean(required=True)
    data_scope = graphene.String(required=True)
    status = graphene.String(required=True)
    created_at = graphene.DateTime(required=True)
    updated_at = graphene.DateTime(required=True)

    @staticmethod
    def from_model(row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        data = dict(row or {})
        if data.get("id") is not None:
            data["id"] = str(data["id"])
        return data


class RoleEdgeType(graphene.ObjectType):
    node = graphene.Field(RoleType, required=True)
    cursor = graphene.String(required=True)


class RoleConnectionType(graphene.ObjectType):
    edges = graphene.List(graphene.NonNull(RoleEdgeType), required=True)
    page_info = graphene.Field(PageInfoType, required=True)
    total_count = graphene.Int(required=True)


class RoleFilterInput(graphene.InputObjectType):
    status = graphene.String()
    code = graphene.String()
    name = graphene.String()
