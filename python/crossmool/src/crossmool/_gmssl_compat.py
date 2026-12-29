"""gmssl 私有 API 兼容闸门。

crossmool 依赖 gmssl 的几个**私有**实现细节，而不是它的公开封装：

* ``CryptSM2._kg`` —— 计算 d*G 与 k*P，用来自己派生公钥、自己控制加密非商用；
* ``CryptSM2._sm3_z`` —— 计算 SM2 签名的 Z 值，用于注入自选 nonce 的签名；
* ``CryptSM2.sign`` —— 接收显式 k 的签名入口；
* ``sm3.sm3_kdf`` —— SM2 的 KDF；
* ``sm4.CryptSM4.one_round`` / ``CryptSM4.sk`` —— 原始 32 轮变换，用于自己实现
  CBC/ECB 的填充处理。

为什么非要碰私有 API：gmssl 的公开 ``encrypt`` / ``sign_with_sm3`` 自己用
``func.random_hex``（Mersenne Twister，密码学不安全）生成 k。crossmool 必须换成
``secrets`` 的 CSPRNG，而这件事只能通过"自己算 k、再走私有入口"实现。

代价是这些名字不受 gmssl 语义化版本保护。因此 ``pyproject.toml`` 把依赖钉成
``gmssl>=3.2.2,<4``，并且在这里做一次导入期存在性检查：升级到不兼容版本时，
用户看到的是一次点名到具体缺失 API 的 ``RuntimeError``，而不是解密到一半的
``AttributeError``。
"""

try:  # pragma: no cover - importlib.metadata 在 3.8+ 一定存在
    from importlib.metadata import PackageNotFoundError, version as _dist_version
except Exception:  # pragma: no cover
    PackageNotFoundError = Exception  # type: ignore[assignment]
    _dist_version = None  # type: ignore[assignment]


def gmssl_version() -> str:
    """已安装的 gmssl 版本号；拿不到时返回 ``unknown``。"""
    if _dist_version is not None:
        try:
            return _dist_version('gmssl')
        except PackageNotFoundError:
            pass
        except Exception:  # pragma: no cover - 元数据损坏
            pass
    try:
        import gmssl

        found = getattr(gmssl, '__version__', None)
        if isinstance(found, str) and found:
            return found
    except Exception:  # pragma: no cover
        pass
    return 'unknown'


def require_private_api(obj, name: str, owner: str = ''):
    """返回 ``obj.name``；不存在时抛出点名该 API 的 RuntimeError。

    ``obj`` 可以是类、模块或实例。``owner`` 仅用于把错误信息写得更具体
    （例如 ``gmssl.sm2.CryptSM2``）。
    """
    attr = getattr(obj, name, None)
    if attr is None:
        label = owner or getattr(obj, '__name__', None) or repr(obj)
        raise RuntimeError(
            'crossmool requires the gmssl private API %s.%s, which is missing in the '
            'installed gmssl %s. crossmool depends on these internals to supply its own '
            'CSPRNG nonce instead of gmssl\'s Mersenne-Twister randomness. Install a '
            'supported version (crossmool pins gmssl>=3.2.2,<4) or adapt '
            'crossmool/_gmssl_compat.py to the new API.' % (label, name, gmssl_version())
        )
    return attr