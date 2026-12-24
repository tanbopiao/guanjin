"""关津 —— 节点接入算子 v1

道统出处：《周礼》司关「掌国货之节，以联门市」；关津讥察出入，
节符相合乃放行。无传者不得越，越者执之。

工程映射：体系节点接入层。节点登记、传符（token）签发（含权限域
与有效期）、验传（符、期、权三验）、吊销、出入留痕。

铭文：执禁讥察，验传乃入。
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import secrets
import time
from typing import Any, Dict, List, Optional


class GuanjinError(Exception):
    """关津算子业务异常。"""


class GuanjinGate:
    """关津渡口：节点接入与验传。

    - register_node：登记节点并签发传符（token = 节点标识 + 随机盐 +
      HMAC 摘要），传符只在签发时完整示人一次，关津只存摘要。
    - validate：验传三关——传符真伪、是否在期、所请权限域是否在授。
    - revoke：吊销节点全部传符，吊销后验传一律不放行。
    """

    def __init__(self, clock: Optional[Any] = None) -> None:
        self._clock = clock or (lambda: time.time())
        self._secret = secrets.token_bytes(32)
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.events: List[Dict[str, Any]] = []

    def _log(self, kind: str, detail: Dict[str, Any]) -> None:
        self.events.append({"ts": self._clock(), "kind": kind, "detail": detail})

    def _token_digest(self, token: str) -> str:
        return hmac.new(self._secret, token.encode("utf-8"),
                        hashlib.sha256).hexdigest()

    def register_node(self, node_id: str, scopes: List[str],
                      ttl: float = 86400.0) -> Dict[str, Any]:
        """登记节点并签发传符。返回一次性完整传符与摘要；此后关津只认摘要。"""
        if not node_id.strip():
            raise GuanjinError("节点标识不可为空")
        if not scopes or any(not s.strip() for s in scopes):
            raise GuanjinError("权限域不可为空")
        if node_id in self.nodes and self.nodes[node_id]["revoked"] is None:
            raise GuanjinError(f"节点 {node_id!r} 已在关册，不得重录")
        token = f"gi_{secrets.token_hex(16)}"
        record = {
            "node_id": node_id,
            "scopes": sorted(set(scopes)),
            "token_digest": self._token_digest(token),
            "issued_at": self._clock(),
            "expires_at": self._clock() + ttl,
            "revoked": None,
        }
        self.nodes[node_id] = record
        self._log("registered", {"node": node_id, "scopes": record["scopes"]})
        return {"token": token, "token_digest": record["token_digest"],
                "expires_at": record["expires_at"]}

    def validate(self, token: str, required_scope: str) -> Dict[str, Any]:
        """验传：真伪、在期、授权三关皆过方放行。"""
        for record in self.nodes.values():
            if hmac.compare_digest(record["token_digest"], self._token_digest(token)):
                if record["revoked"] is not None:
                    self._log("denied", {"node": record["node_id"], "reason": "revoked"})
                    raise GuanjinError("传符已吊销，不得越关")
                now = self._clock()
                if now > record["expires_at"]:
                    self._log("denied", {"node": record["node_id"], "reason": "expired"})
                    raise GuanjinError("传符过期，请重新签发")
                if required_scope not in record["scopes"]:
                    self._log("denied",
                              {"node": record["node_id"], "reason": "scope",
                               "scope": required_scope})
                    raise GuanjinError(f"未授此权：{required_scope!r} 不在传符之内")
                self._log("passed", {"node": record["node_id"], "scope": required_scope})
                return {"node": record["node_id"], "scope": required_scope, "ok": True}
        self._log("denied", {"node": None, "reason": "unknown_token"})
        raise GuanjinError("无此传符，不得越关")

    def revoke(self, node_id: str, reason: str) -> None:
        """吊销节点传符。"""
        if node_id not in self.nodes:
            raise GuanjinError(f"关册无此节点：{node_id}")
        if self.nodes[node_id]["revoked"] is not None:
            raise GuanjinError("节点已吊销，不得再吊")
        if not reason.strip():
            raise GuanjinError("吊销须载明缘由")
        self.nodes[node_id]["revoked"] = self._clock()
        self._log("revoked", {"node": node_id, "reason": reason.strip()})

    def rotate_pass(self, node_id: str, ttl: float = 86400.0) -> Dict[str, Any]:
        """换传：旧符随新符签发即刻作废（关册原位换符，不另立节点）。"""
        if node_id not in self.nodes:
            raise GuanjinError(f"关册无此节点：{node_id}")
        record = self.nodes[node_id]
        if record["revoked"] is not None:
            raise GuanjinError("节点已吊销，须重新登记")
        token = f"gi_{secrets.token_hex(16)}"
        record["token_digest"] = self._token_digest(token)
        record["scopes"] = sorted(set(record["scopes"]))
        record["issued_at"] = self._clock()
        record["expires_at"] = self._clock() + ttl
        self._log("rotated", {"node": node_id})
        return {"token": token, "token_digest": record["token_digest"],
                "expires_at": record["expires_at"]}

    def ledger(self) -> List[Dict[str, Any]]:
        """导出出入留痕（只读深拷贝）。"""
        return copy.deepcopy(self.events)
