"""Attaques et analyses (section 7 du sujet). À lancer depuis la racine du projet :

    python -m attaques.attaque1_nonce_dsa          deux signatures avec le même k
    python -m attaques.attaque2_anniversaires      collision sur une empreinte tronquée
    python -m attaques.attaque3_graine_faible      graine devinée, puis bulletin forgé
    python -m attaques.attaque4_bordereau          bordereau modifié, l'audit le voit
    python -m attaques.analyse5_rabin              faiblesse de l'enveloppe Rabin du sujet
    python -m attaques.analyse6_drbg               biais des premières sorties du DRBG
    python -m attaques.bonus_image                 image PBM chiffrée en ECB puis en CTR
"""
