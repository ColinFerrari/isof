"""
Vérification des signatures ISOF.

Deux niveaux de signature coexistent dans le format :

    Niveau 1 : SHA-256 sur les données canonicalisées.
        Garantit que le fichier n'a pas été modifié après export.
        N'authentifie pas l'émetteur, n'importe qui peut recalculer le hash.

    Niveau 2 : ECDSA P-256 avec certificat X.509 émis par IsoFind ou par une.
    autre autorité de confiance.
        Authentifie le laboratoire émetteur via la PKI IsoFind.
        Le certificat laboratoire est signé par l'Issuing CA IsoFind,
        elle-même signée par la Root CA embarquée dans ce package.

La vérification niveau 2 fonctionne hors-ligne : le Root CA et l'Issuing CA
sont inclus dans le package (dossier trust/). Aucune requête réseau n'est faite.

Le mécanisme de signature est strictement identique pour les fichiers v1.0,
v1.1, v1.2 et v1.3 : le scope porte sur les blocs de haut niveau (samples, methods,
purification, created_by...) dont le contenu a pu évoluer, mais la structure
du bloc signature elle-même n'a pas changé.
**********************************************************************
ISOF Signature Verification.

Two signature levels coexist in the format:

    Level 1: SHA-256 on canonicalized data.
        Guarantees that the file has not been modified after export.
        Does not authenticate the sender; anyone can recalculate the hash.

    Level 2: ECDSA P-256 with an X.509 certificate issued by IsoFind or by
    another trust authority.
        Authenticates the sending laboratory via the IsoFind PKI.
        The laboratory certificate is signed by the IsoFind Issuing CA,
        which is itself signed by the Root CA embedded in this package.

Level 2 verification works offline: the Root CA and the Issuing CA
are included in the package (trust/ folder). No network requests are made.

The signature mechanism is strictly identical across v1.0, v1.1, v1.2 and v1.3
files: the scope covers top-level blocks (samples, methods, purification,
created_by...) whose content may have evolved, but the signature block
structure itself has not changed.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .exceptions import ISOfSignatureError
from .models import Signature
from ._canon import canonicalize, canonicalize_legacy

# Chemin vers les certificats de confiance embarqués dans le package.
# On les embarque pour permettre la vérification offline, critique pour
# les environnements classifiés ou déconnectés.
#*****************************************************************
# Path to the trusted certificates embedded in the package.
# We include them to enable offline verification, which is critical for
# classified or disconnected environments.

_TRUST_DIR = Path(__file__).parent / "trust"
_ROOT_CA    = _TRUST_DIR / "isofind_root_ca.pem"
_ISSUING_CA = _TRUST_DIR / "isofind_issuing_ca.pem"


@dataclass(frozen=True)
class VerificationResult:
    """
    Résultat d'une vérification de signature.

    `valid` est False dans deux cas très différents :
    1) La signature est présente mais le hash/la signature cryptographique
      ne correspond pas aux données (fichier modifié).
    2) Aucune signature n'est présente dans le fichier.

    `reason` permet de distinguer les deux depuis le code appelant.
    ***************************************************************
    Signature verification result.

    `valid` is False in two very different cases:
    1) The signature is present, but the hash/cryptographic signature
    does not match the data (modified file).
    2) No signature is present in the file.

    `reason` allows us to distinguish between the two from the calling code.
    """

    valid: bool
    level: int          # 0 si aucune signature | 0 if no signature
    reason: Optional[str]
    signer: Optional[str]
    signed_at: Optional[str]

    def __bool__(self) -> bool:
        return self.valid


_NO_SIGNATURE = VerificationResult(
    valid=False, level=0,
    reason="No signature in the file",
    signer=None, signed_at=None
)


def verify(raw_doc: dict, sig: Signature) -> VerificationResult:
    """
    Point d'entrée principal, dispatche selon le niveau de signature.
    Main entry point, dispatches according to signature level.
    """
    if sig.level == 1:
        return _verify_level1(raw_doc, sig)
    if sig.level == 2:
        return _verify_level2(raw_doc, sig)
    raise ISOfSignatureError(f"Signature level unknown: {sig.level}")


def _canonicalize(payload: dict) -> bytes:
    """
    Forme signée : celle de JSON.stringify côté logiciel (voir _canon.py).
    Signed form: that of JSON.stringify on the software side (see _canon.py).
    """
    return canonicalize(payload)


def _formes(payload: dict):
    """
    Formes candidates, la canonique d'abord. La forme des versions antérieures
    à 1.3.0 n'est essayée qu'ensuite, pour les fichiers qu'elles ont signés :
    les deux décrivent les mêmes valeurs, le contrôle n'en est pas affaibli.
    ***********************************************************************
    Candidate forms, the canonical one first. The form of versions before
    1.3.0 is only tried afterwards, for the files they signed: both describe
    the same values, so the check is not weakened.
    """
    yield canonicalize(payload)
    legacy = canonicalize_legacy(payload)
    yield legacy


def _verify_level1(raw_doc: dict, sig: Signature) -> VerificationResult:
    """
    Vérification SHA-256, niveau 1.
    *******************************************************************
    SHA-256 verification, level 1.
    """
    if not sig.hash:
        raise ISOfSignatureError("Signature niveau 1 sans champ 'hash'")

    payload = {block: raw_doc.get(block) for block in sig.scope}

    if any(hashlib.sha256(f).hexdigest() == sig.hash for f in _formes(payload)):
        return VerificationResult(
            valid=True, level=1, reason=None,
            signer=sig.signed_by, signed_at=sig.signed_at
        )
    return VerificationResult(
        valid=False, level=1,
        reason="Hash SHA-256 non concordant, données modifiées après signature",
        signer=sig.signed_by, signed_at=sig.signed_at
    )


def _verify_level2(raw_doc: dict, sig: Signature) -> VerificationResult:
    """
    Vérification ECDSA P-256 avec chaîne PKI IsoFind, niveau 2.

    La chaîne de confiance attendue est :
      IsoFind Root CA → IsoFind Issuing CA → certificat laboratoire
    **********************************************************************
    ECDSA P-256 verification with IsoFind PKI chain, level 2.

    The expected chain of trust is:
      IsoFind Root CA → IsoFind Issuing CA → lab certificate
    """
    try:
        import base64 as _b64
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509 import load_pem_x509_certificate
    except ImportError:
        raise ISOfSignatureError(
            "The 'cryptography' package is required to verify level 2 signatures. "
            "pip install isof  (ou pip install cryptography)"
        )

    if not sig.certificate_pem:
        return VerificationResult(
            valid=False, level=2,
            reason="Level 2 signature without an embedded certificate in the file",
            signer=sig.signed_by, signed_at=sig.signed_at
        )

    # Charger le certificat laboratoire
    # Load the lab certificate
    try:
        lab_cert = load_pem_x509_certificate(sig.certificate_pem.encode())
    except Exception as e:
        raise ISOfSignatureError(f"Laboratory certificate illegible: {e}") from e

    # Résoudre l'Issuing CA depuis la chaîne embarquée (index 1) si disponible,
    # sinon depuis le dossier trust/ du package.
    # Resolve the Issuing CA from the embedded chain (index 1) if available,
    # otherwise fall back to the package trust/ directory.
    issuing_cert_pem = None
    if isinstance(sig.certificate_chain, list) and len(sig.certificate_chain) > 1:
        try:
            issuing_cert_pem = _b64.b64decode(sig.certificate_chain[1]).decode("utf-8")
        except Exception:
            issuing_cert_pem = None

    try:
        _verify_chain(lab_cert, issuing_cert_pem=issuing_cert_pem)
    except Exception as e:
        return VerificationResult(
            valid=False, level=2,
            reason=f"Invalid chain of trust: {e}",
            signer=sig.signed_by, signed_at=sig.signed_at
        )

    # Vérifier la signature ECDSA sur le payload canonicalisé
    # Verify the ECDSA signature on the canonicalized payload
    payload = {block: raw_doc.get(block) for block in sig.scope}

    if not sig.hash:
        raise ISOfSignatureError("Level 2 signature without a 'hash' field (ECDSA signature)")

    # La signature est encodée en base64 (ECDSA-P256) ou en hex (usage legacy)
    # The signature is base64-encoded (ECDSA-P256) or hex-encoded (legacy usage)
    try:
        try:
            sig_bytes = _b64.b64decode(sig.hash)
        except Exception:
            sig_bytes = bytes.fromhex(sig.hash)
        pub_key = lab_cert.public_key()
        for forme in _formes(payload):
            try:
                pub_key.verify(sig_bytes, forme, ec.ECDSA(hashes.SHA256()))
                break
            except InvalidSignature:
                continue
        else:
            raise InvalidSignature()
    except InvalidSignature:
        return VerificationResult(
            valid=False, level=2,
            reason="Invalid ECDSA signature, data modified after signing",
            signer=sig.signed_by, signed_at=sig.signed_at
        )
    except Exception as e:
        raise ISOfSignatureError(f"Error during ECDSA verification: {e}") from e

    # Extraire le CN du certificat labo pour l'affichage
    # Extract the lab cert CN for display
    try:
        cn = lab_cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except (IndexError, Exception):
        cn = sig.signed_by

    return VerificationResult(
        valid=True, level=2, reason=None,
        signer=cn, signed_at=sig.signed_at
    )


# Racines supplémentaires, ajoutées par l'appelant : une PKI de test ou un
# déploiement souverain ajoute ici sa propre racine. L'AC émettrice embarquée
# dans un fichier ne vaut jamais ancre de confiance par elle-même.
# ***************************************************************************
# Extra roots, added by the caller: a test PKI or a sovereign deployment adds
# its own root here. An Issuing CA embedded in a file is never a trust anchor
# on its own.
_EXTRA_ROOTS: list = []


def add_trust_root(pem) -> None:
    """
    Ajoute une racine de confiance (texte PEM ou chemin vers un fichier PEM).
    Adds a trust root (PEM text or path to a PEM file).
    """
    from cryptography.x509 import load_pem_x509_certificate

    if isinstance(pem, Path) or (isinstance(pem, str) and "BEGIN CERTIFICATE" not in pem):
        pem = Path(pem).read_text(encoding="utf-8")
    _EXTRA_ROOTS.append(load_pem_x509_certificate(pem.encode()))


def clear_trust_roots() -> None:
    """Retire les racines ajoutées. | Removes the added roots."""
    _EXTRA_ROOTS.clear()


def _roots() -> list:
    from cryptography.x509 import load_pem_x509_certificate

    roots = list(_EXTRA_ROOTS)
    if _ROOT_CA.exists():
        roots.insert(0, load_pem_x509_certificate(_ROOT_CA.read_bytes()))
    return roots


def _is_ca(cert) -> bool:
    from cryptography import x509

    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        return False


def _verify_chain(lab_cert, issuing_cert_pem: str | None = None) -> None:
    """
    Vérifie la chaîne racine -> AC émettrice -> certificat laboratoire.

    L'AC émettrice vient de la chaîne embarquée (index 1) si elle est fournie,
    sinon du dossier trust/ du package. Dans les deux cas elle doit être une
    autorité et avoir été émise par une racine de confiance : sans ce contrôle,
    n'importe qui pouvait embarquer sa propre AC et produire un fichier
    « niveau 2 » au nom de n'importe quel laboratoire.

    Pas de contrôle de révocation ici : les fichiers ISOF sont conçus pour être
    vérifiables hors ligne. La révocation reste du ressort de l'application.
    **************************************************************************
    Verifies the chain root -> Issuing CA -> laboratory certificate.

    The Issuing CA comes from the embedded chain (index 1) when provided,
    otherwise from the package trust/ directory. In both cases it must be a CA
    and must have been issued by a trusted root: without this check, anyone
    could embed their own CA and produce a "level 2" file in the name of any
    laboratory.

    No revocation check here: ISOF files are designed to be verifiable offline.
    Revocation remains the application's responsibility.
    """
    from cryptography.x509 import load_pem_x509_certificate

    if issuing_cert_pem:
        issuing_cert = load_pem_x509_certificate(issuing_cert_pem.encode())
    else:
        if not _ISSUING_CA.exists():
            raise ISOfSignatureError(
                f"Issuing CA IsoFind not found in the package ({_ISSUING_CA}). "
                "Reinstall isof or use trust_store='system'."
            )
        issuing_cert = load_pem_x509_certificate(_ISSUING_CA.read_bytes())

    if not _is_ca(issuing_cert):
        raise ValueError("The issuing certificate is not a certification authority")

    roots = _roots()
    if not roots:
        raise ISOfSignatureError(f"No trust root available ({_ROOT_CA}).")
    for root in roots:
        try:
            issuing_cert.verify_directly_issued_by(root)
            break
        except Exception:
            continue
    else:
        raise ValueError("The Issuing CA does not chain to a trusted IsoFind root")

    try:
        lab_cert.verify_directly_issued_by(issuing_cert)
    except Exception as e:
        raise ValueError(f"The certificate is not signed by the Issuing CA: {e}") from e
