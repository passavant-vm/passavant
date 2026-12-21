# Contribuer à Passavant / Contributing to Passavant

**FR.** Merci de votre intérêt pour Passavant. Le projet est expérimental : les changements du format pivot sont rares et discutés
avant d'être faits.

1. Ouvrez d'abord une *issue* qui décrit le problème ou la proposition.
2. Une modification d'un interpréteur doit garder la conformité : `npm run conformance` (avec les interpréteurs que vous
   pouvez activer) et `node --test --test-force-exit test/*.test.ts` doivent passer. Un écart avec la machine de
   référence (`src/vm.ts`) est un bogue, sauf s'il est déclaré dans `test/corpus.ts`.
3. Ne changez pas le format pour une seule chaîne. Toute extension fait monter `PIVOT_VERSION`.
4. Principe du projet : **ne jamais deviner**. Ce qui n'a pas d'équivalent sûr devient `opaque` ou un refus explicite.
5. Ne mettez aucune clé, phrase secrète, adresse personnelle ni donnée de joueur dans le dépôt, les essais ou les
   *issues*.
6. Vulnérabilités : ne les signalez pas en public, voir `SECURITY.md`.
7. Les échanges suivent `CODE_OF_CONDUCT.md` (règles et modération).

En contribuant, vous acceptez que votre contribution soit publiée sous la licence du dépôt (fichier `LICENSE`).

**EN.** Open an issue first. Changes to interpreters must keep conformance: `npm run conformance` and the test suite
must pass. A divergence from the reference machine is a bug unless it is declared in `test/corpus.ts`. Never commit
keys, seed phrases or personal data. Report vulnerabilities privately (see `SECURITY.md`). Contributions are
accepted under the repository license.
