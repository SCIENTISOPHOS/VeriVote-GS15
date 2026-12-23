"""
libgs15 - la "petite bibliothèque" cryptographique du projet VeriVote-GS15.

Le code est dans le dossier blocs/, un fichier par bloc du sujet. Ce fichier ne
fait que tout rassembler : il suffit d'écrire `from libgs15 import hash_gs`.

Aucune bibliothèque de cryptographie n'est utilisée (ni hashlib, ni secrets...).
"""

from blocs.bloc1_arithmetique import (          # Bloc 1 - arithmétique
    ErreurGS, bezout, entier_vers_octets, generer_premier, generer_premier_sur,
    inverse_mod, miller_rabin, octets_vers_entier, pgcd, puissance, puissance_mod,
    taille_octets,
)
from blocs.bloc2_aes import (                   # Bloc 2 - AES-GS-128
    AES, AES_GS, POLY_AES, POLY_GS, aes_cbc_chiffrer, aes_cbc_dechiffrer, aes_ctr,
    aes_ecb, gf_inverse, gf_mult, rotl8, sbox_aes, sbox_gs, xor_octets,
)
from blocs.bloc3_hachage import (               # Bloc 3 - HASH-GS et HMAC-GS
    IV_HASH, bourrage_md, egalite_sure, hash_gs, hmac_gs,
)
from blocs.bloc4_alea import (                  # Bloc 4 - KDF-GS et DRBG-GS
    DRBG, PERIODE_GRAINE, generer_blum, kdf_gs,
)
from blocs.bloc5_elgamal import (               # Bloc 5 - ElGamal, BSGS, Chaum-Pedersen
    Domaine, bsgs, cp_prouver, cp_verifier, defaut_domaine, elgamal_chiffrer,
    elgamal_dechiffrer, elgamal_produit, est_dans_groupe, generer_cles, generer_domaine,
)
from blocs.bloc6_rabin import (                 # Bloc 6 - Rabin-GS
    REDONDANCE, rabin_envelopper, rabin_ouvrir, rabin_racines,
)
from blocs.bloc7_dsa import (                   # Bloc 7 - DSA-GS
    dsa_hacher, dsa_nonce, dsa_signer, dsa_signer_avec_k, dsa_verifier, dsa_verifier_hache,
)
