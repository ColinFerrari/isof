"""
Forme canonique des blocs signés.

La signature porte sur les octets de JSON.stringify(payload) tel que le
logiciel IsoFind les produit. json.dumps écrit les nombres autrement : 2e-05
au lieu de 0.00002, 1.0 au lieu de 1, 1e+16 au lieu de 10000000000000000.
Un fichier signé par le logiciel qui contenait une incertitude de 87Sr/86Sr
ou un rapport entier ne se vérifiait donc pas en Python. Les nombres suivent
ici l'algorithme Number::toString d'ECMAScript ; le reste (chaînes, ordre des
clés, séparateurs) était déjà identique.
**************************************************************************
Canonical form of signed blocks.

The signature covers the bytes of JSON.stringify(payload) as produced by the
IsoFind software. json.dumps writes numbers differently: 2e-05 instead of
0.00002, 1.0 instead of 1, 1e+16 instead of 10000000000000000. A file signed by
the software that contained an 87Sr/86Sr uncertainty or an integral ratio
therefore failed verification in Python. Numbers here follow ECMAScript's
Number::toString algorithm; everything else (strings, key order, separators)
was already identical.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal


def js_number(v) -> str:
    """Écriture d'un nombre par JSON.stringify. | Number as JSON.stringify writes it."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if math.isnan(v) or math.isinf(v):
        # JSON.stringify écrit null pour NaN et l'infini.
        return "null"
    if v == 0:
        return "0"
    signe = "-" if v < 0 else ""
    # repr donne les chiffres significatifs les plus courts qui relisent le
    # même double : ce sont aussi ceux qu'ECMAScript retient.
    t = Decimal(repr(abs(v))).normalize().as_tuple()
    chiffres = "".join(str(c) for c in t.digits)
    k = len(chiffres)
    n = t.exponent + k
    if k <= n <= 21:
        s = chiffres + "0" * (n - k)
    elif 0 < n <= 21:
        s = chiffres[:n] + "." + chiffres[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + chiffres
    else:
        e = n - 1
        s = chiffres[0] + ("." + chiffres[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return signe + s


def _ecrire(o, out: list) -> None:
    if o is None:
        out.append("null")
    elif isinstance(o, (bool, int, float)):
        out.append(js_number(o))
    elif isinstance(o, str):
        out.append(json.dumps(o, ensure_ascii=False))
    elif isinstance(o, dict):
        out.append("{")
        for i, (k, v) in enumerate(o.items()):
            if i:
                out.append(",")
            out.append(json.dumps(str(k), ensure_ascii=False))
            out.append(":")
            _ecrire(v, out)
        out.append("}")
    elif isinstance(o, (list, tuple)):
        out.append("[")
        for i, v in enumerate(o):
            if i:
                out.append(",")
            _ecrire(v, out)
        out.append("]")
    else:
        raise TypeError(f"Type non sérialisable : {type(o).__name__}")


def canonicalize(payload) -> bytes:
    out: list = []
    _ecrire(payload, out)
    return "".join(out).encode("utf-8")


def canonicalize_legacy(payload) -> bytes:
    """
    Forme des versions antérieures à 1.3.0, gardée pour vérifier les fichiers
    qu'elles ont signés. | Form of versions before 1.3.0, kept to verify
    the files they signed.
    """
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
