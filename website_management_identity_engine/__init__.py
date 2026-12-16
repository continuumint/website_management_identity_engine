#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Website Management Identity Engine package exports.

The gateway deploys ``IdentityEngine`` with the single
``identity_graphql`` dispatch method (plan §3).
"""
from .main import IdentityEngine, deploy

__all__ = ["IdentityEngine", "deploy"]
