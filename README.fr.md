# tapetum

**Un atelier de reverse-engineering en Rust pur : un moteur d'analyse unique,
derrière une ligne de commande, un serveur MCP pour agents IA et une fenêtre
native.**

Nommé d'après le *tapetum lucidum*, la couche réfléchissante derrière la
rétine qui laisse les animaux nocturnes voir dans le noir.

[![CI](https://github.com/serameza/tapetum/actions/workflows/ci.yml/badge.svg)](https://github.com/serameza/tapetum/actions/workflows/ci.yml)
[![Licence : Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)

tapetum lit un binaire tel qu'il est : PE, ELF, Mach-O, un programme DOS ou un
blob brut. Il trouve les fonctions, suit le code, nomme ce que le fichier et
les symboles qui l'accompagnent nomment, liste les chaînes que le code lit
vraiment, et en x86 il réécrit du C. Il n'a besoin d'aucun autre outil, ni de
Java, ni de base de données : un exécutable, et tout ce qu'il apprend est
imprimé ou gardé dans de petits fichiers texte à côté du binaire.

Statut : **0.1**. Ça marche, c'est testé, et la sortie comme les interfaces
bougeront encore.

## Démarrage

```
cargo build --release
target/release/tapetum info programme.exe
target/release/tapetum functions programme.exe
target/release/tapetum decompile programme.exe 0x1400017b0
target/release/tapetum mcp          # un serveur MCP sur stdin/stdout
```

Une chaîne Rust stable est le seul prérequis. `tapetum` sans argument liste
toutes les commandes.

## Une session

Sur `lzfse.exe`, l'outil natif livré avec Ghidra 12.1.4 (le binaire d'exemple
utilisé dans les tests) :

```
$ tapetum info lzfse.exe
file       : lzfse.exe
format     : PE (arch x64, 64-bit)
sha256     : 6ea4781fee286d073c5050541081a5f31d3d6dd1df8b184242e519115fe7c40c
image base : 0x140000000
entry      : 0x140007328
sections   :  (name, range, code, rights)
  .text      0x0000000140001000-0x0000000140024c00 [X] exec  r-x
  .rdata     0x0000000140025000-0x0000000140034800 [ ] exec  r--
  ...
imports    : 86 symbols, from 1 library
exports    : 0
functions  : 688 (5 named, 19 thunks, 547 recorded by the file, 34 incomplete, 5 never returning)
strings    : 760
analysis   : can: function graphs and references, decompile, verify_decompilation, list_switches, emulate

$ tapetum xrefs lzfse.exe 0x1400259e0
0x0000000140001f06  data

$ tapetum decompile lzfse.exe 0x1400017b0
-- 458 instructions -> 241 lines, 0 goto, 0 __asm
// 0x1400017b0
int sub_1400017b0(uint32_t a1, uint64_t *a2, int a3)
{
    ...
```

688 fonctions en 135 ms sur ce fichier ; `kernel32.dll` (2 651 fonctions) en
227 ms ; un `bash` Linux (2 350) en 400 ms, sur la machine de développement.

Une adresse s'écrit `0x1400017b0`, en hexa nu, en décimal, ou par un nom :
celui que donne le fichier, un renommage, ou `sub_<adresse>` comme
`functions` liste une fonction sans nom. Toute commande qui liste accepte
`--filter`, `--offset`, `--limit` et `--json`.

## Ce qu'il fait

| | |
|---|---|
| **Formats** | PE32, PE32+, ELF, Mach-O (fin), DOS MZ et COM ; un blob sans en-tête avec `--arch` et `--base` |
| **Désassemblage** | x86, x86-64 (iced-x86, syntaxe NASM), ARM64, ARM32, Thumb, MIPS, PowerPC, RISC-V, 6502, 68000, V850, ARC |
| **Analyse** | Bornes de fonctions et graphes de flux, références croisées (code et données), graphe d'appels, chaînes filtrées par ce que le code lit, thunks, fonctions sans retour, tables de saut, pointeurs vers le code |
| **Décompilateur** | x86-64 (Win64 et System V), x86-32, x86-16 vers C : SSA, variables et pointeurs typés, structures, classes par RTTI, boucles, switch |
| **Vérification** | `verify` exécute côte à côte le code machine d'une fonction et le C décompilé, et dit s'ils concordent |
| **Symboles** | Exports, tables des symboles, symboles publics PDB, DWARF ; démangle le C++ (GNU et les formes courantes de MSVC), Rust, et une partie de Swift |
| **Noms de bibliothèque** | Signatures de fonctions dans la tradition FLIRT, construites depuis vos propres bibliothèques |
| **Annotations** | Renommages, commentaires et signets dans `<binaire>.rsym` ; structures, enums, typedefs et prototypes dans `<binaire>.rstype` |
| **Émulation** | x86-64 scalaire : registres, drapeaux, pile ; et un petit solveur symbolique sur une fenêtre d'instructions |
| **DEX et .NET** | Chaînes, types, méthodes et classes DEX ; quelles méthodes chargent une chaîne ou appellent quoi, et atteignabilité d'une méthode jusqu'à un puits à travers plusieurs DEX ; .NET : en-tête COR20 et noms de types |
| **Firmware** | Les en-têtes de conteneurs dans une image de firmware (ELF, PE, DEX, uImage, FDT, SquashFS, gzip, xz, zip…) |
| **Débogage** | Windows : débogueur local pour x64, WOW64 et DOS 16 bits (points d'arrêt logiciels et matériels), et un agent distant |
| **Automatisation** | Scripts et greffons Rhai, avec limites de ressources ; `diff` et `similar` de deux binaires ; instantanés JSON et IR |

### Par architecture

| | x86-64 | x86-32 | x86-16 | ARM64 | ARM32, Thumb, MIPS, PPC, RISC-V, 6502, 68000, V850, ARC |
|---|---|---|---|---|---|
| Désassemblage | oui | oui | oui | oui | oui (sous-ensembles pour 68000, V850, ARC) |
| Fonctions, CFG, xrefs, graphe d'appels, chaînes | oui | oui | oui | oui | bornes seulement |
| Tables de saut | oui | oui | oui | oui (formes de clang et GCC) | non |
| Décompilateur et `verify` | oui | oui | oui | non | non |
| Émulation | oui | non | non | non | non |

En ARM64, les fonctions viennent des enregistrements du fichier lui-même
(`.pdata`, les FDE d'`.eh_frame`, `LC_FUNCTION_STARTS`), des cibles d'appel
et des pointeurs stockés ; les registres sont suivis pour résoudre `adrp` +
`add` et les slots de GOT ; les morceaux d'une fonction que MSVC ou clang-cl
enregistre en plusieurs entrées d'unwind sont recousus. Le décodeur ARM64 est
vérifié instruction par instruction contre `yaxpeax-arm` par un test.

## Un moteur, trois front-ends

`tapetum/src/session.rs` est le moteur : une image chargée, son analyse, ses
noms, ses types et ses index, derrière des requêtes typées. La ligne de
commande, le serveur MCP et la fenêtre n'impriment que ce qu'il retourne :
aucun des trois ne peut être en désaccord avec les autres sur ce qu'est une
fonction ni sur son nom.

### Le serveur MCP

`tapetum mcp` parle le Model Context Protocol sur stdin et stdout (JSON-RPC
2.0 ; versions de protocole 2024-11-05, 2025-03-26 et 2025-06-18). Vingt-quatre
outils, qui répondent en texte et en JSON, avec des listes paginées :

- ouvrir et fermer : `open_binary` (PE, ELF, Mach-O, DOS, un blob avec `arch`
  et `base`), `close_binary`
- lecture : `get_binary_info`, `list_functions`, `get_function`, `disassemble`,
  `xrefs`, `call_graph`, `list_strings`, `list_symbols`, `list_switches`,
  `search_bytes`, `read_bytes`, `decompile`, `verify_decompilation`, `emulate`
- écriture, dans `<binaire>.rsym` et `<binaire>.rstype` : `rename`,
  `set_comment`, `set_function_signature`, et `list_comments`
- sans binaire ouvert : `scan_containers`, `dex_info`, `dex_refs`, `dex_reach`

Pour un client configuré en JSON :

```json
{
  "mcpServers": {
    "tapetum": { "command": "/chemin/vers/tapetum", "args": ["mcp"] }
  }
}
```

Avec Claude Code : `claude mcp add tapetum -- /chemin/vers/tapetum mcp`.

Trois règles que le serveur tient, parce qu'un binaire n'est pas digne de
confiance : chaque réponse porte `_meta.untrusted_content`, pour qu'un client
sache qu'une chaîne lue dans le binaire est une donnée et non une instruction ;
un `open_binary` qui échoue laisse le binaire précédent ouvert ; et un outil
qui échoue répond par `isError` au lieu de couper la connexion. Le serveur ne
lance aucun programme.

### La fenêtre

`tapetum ui [binaire]` ouvre une fenêtre Win32 native (Windows seulement) avec
les fonctions, les chaînes, les sections, le désassemblage et la sortie du
décompilateur du binaire ouvert, pour toute architecture que tapetum charge.

## Décompiler, puis vérifier

Un décompilateur ne vaut que ce qu'on peut prouver de lui. `tapetum verify
<binaire> <fonction|--all>` interprète le code machine d'une fonction et le C
qu'on en a décompilé sur les mêmes entrées (huit jeux de registres et de
mémoire par défaut) et compare leurs résultats et leurs effets (valeurs
retournées, mémoire écrite, appels faits) : *concordant*, *fausse*
(*wrong*), *indéfinie* (le code lit une valeur jamais posée), ou *non
concluante* (une boucle qui ne finit pas, une instruction que la machine ne
modélise pas). Sur `lzfse.exe` :

```
$ tapetum verify lzfse.exe --all
functions      : 669 (thunks and 0 exception cleanup parts or interrupt handlers excluded), 8 runs each
undefined      : 8 (1.2 %)
inconclusive   : 12 (1.8 %)
errors/panics  : 0
```

Aucune fonction n'est déclarée fausse. L'émulateur lui-même est testé contre
le vrai processeur (`tests/verify.rs`).

## Robustesse

Un binaire est une entrée non fiable. Rien en lui n'est pris pour une
promesse : une taille lue dans un en-tête ne dimensionne jamais une
allocation, une lecture au-delà de ce que l'image mappe ne rend rien, et tout
parcours piloté par le fichier a une fin qui lui appartient. Un fichier
malformé donne une erreur ou un résultat partiel, jamais un plantage ni un
blocage.

`examples/fuzz.rs` est un fuzzer déterministe par mutation qui fait passer
chaque mutant par tous les chargeurs, l'analyse, le décompilateur, l'IR,
DWARF, les démangleurs, DEX, .NET, les scanneurs de firmware et les décodeurs
bruts :

```
cargo run --profile fuzz --example fuzz -- 500 seed1.exe seed2.so
cargo run --profile fuzz --example fuzz -- 0 fuzz-out/<une entrée gardée>   # rejouer
```

Il a trouvé, et fait corriger, sept défauts réels pendant le développement,
dont trois dans les chargeurs Mach-O d'une dépendance. Chacun a son test de
non-régression. `cargo test --release` lance 258 tests sous Windows et 248
sous Linux : les dix qui comparent l'émulateur au vrai processeur demandent
Windows x86-64.

## Bases de signatures

tapetum nomme le code de bibliothèque par signature, mais n'en livre aucune :
une base est dérivée du code des bibliothèques depuis lesquelles elle est
construite. Construisez la vôtre depuis les copies que vous avez le droit
d'utiliser : `scripts/build-sigs.ps1` (les DLL de Windows), `tapetum
flirt-build <binaire> <module> <out.reasig>` (un binaire à la fois), `tapetum
flirt-lib <out.reasig> <static.lib>...` (les bibliothèques statiques). Détails
dans [`sigs/README.md`](sigs/README.md).

## Limites

- Pas de décompilateur ARM64 : `decompile` le dit au lieu de deviner.
- ARM32, Thumb, MIPS, PowerPC et RISC-V n'ont que les bornes des fonctions,
  pas de graphes.
- Un `br` ARM64 dont le registre n'est pas lu dans une table bornée reste non
  résolu (c'est ce que signifie *incomplete* dans `info`).
- Le serveur MCP est testé sur un tube et en processus, pas encore avec un
  vrai client.
- La fenêtre et le débogueur local sont propres à Windows. L'agent distant a
  des sources Linux et macOS qui n'ont pas été exécutées.
- Une image qui demande plus de 256 Mio mappés, et un Mach-O « fat », sont
  refusés.

## Organisation

```
tapetum/       l'atelier : le moteur (session.rs), le serveur MCP (mcp.rs),
               l'analyse (analysis.rs, aarch64.rs), le décompilateur (dec/),
               les chargeurs, le débogueur, la fenêtre
lzfse/         un port en Rust du codec LZFSE/LZVN d'Apple
lzfse-cli/     un port en Rust de son outil en ligne de commande
sigs/          comment construire des bases de signatures (aucune n'est livrée)
scripts/       build-sigs.ps1
```

## Licence

Apache-2.0, sauf `lzfse/` et `lzfse-cli/`, qui sont des ports des sources
BSD d'Apple et gardent leur licence et leur mention de copyright. Les notices
des dépendances sont dans [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

[Contribuer](CONTRIBUTING.md) · [Politique de sécurité](SECURITY.md)
