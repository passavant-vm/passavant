# Sécurité de Passavant / Passavant security

**FR.** Ce code est **expérimental et non audité**. Il ne doit pas garder de valeurs réelles. Aucun programme de prime
aux bogues (*bug bounty*) n'existe : aucune récompense n'est promise.

**Signaler une vulnérabilité** : n'ouvrez pas d'*issue* publique. Utilisez le signalement privé de GitHub
(onglet *Security* → *Report a vulnerability*) sur le dépôt. Indiquez :

- l'interpréteur ou le module concerné (`contracts/`, `*-host/`, `src/bytecode.ts`, `registre/`, `navigateur/`…) ;
- un programme ou un scénario qui reproduit le problème (idéalement un cas pour `test/corpus.ts` ou `test/isolation.test.ts`) ;
- l'effet : écriture dans l'état d'un autre programme, contournement d'autorisation, écart avec la machine de référence…

Nous accusons réception dès que possible, sans délai garanti. Le correctif est publié avec une mention du signalement,
si vous le souhaitez.

Périmètre : le code de ce dépôt. Les chaînes, portefeuilles et bibliothèques tiers relèvent de leurs propres
mainteneurs.

**EN.** Experimental, unaudited code. Do not use it to hold real value. There is no bug bounty. Report vulnerabilities
privately through GitHub's *Report a vulnerability* feature, not in a public issue. Include the affected component, a
reproducing program or scenario, and the impact. There is no guaranteed response time.
