<div align="center">

[English](README.md) · **Français**

<img src="docs/assets/tapetum-logo.svg" alt="tapetum" width="120" height="120">

# tapetum

### Sachez ce que fait un programme quand vous n'en avez pas les sources.

**En une commande, en une seconde — pas de projet, pas de Java, un seul exécutable.**

[![CI](https://img.shields.io/github/actions/workflow/status/serameza/tapetum/ci.yml?style=for-the-badge&label=CI)](https://github.com/serameza/tapetum/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/serameza/tapetum?style=for-the-badge)](https://github.com/serameza/tapetum/releases/latest)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue?style=for-the-badge)](LICENSE)
[![Windows · Linux · macOS](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-4493F8?style=for-the-badge)](docs/REFERENCE.md#platforms)
[![MCP : 25 outils pour votre agent IA](https://img.shields.io/badge/MCP-25%20outils-8A2BE2?style=for-the-badge)](#depuis-votre-agent-ia)

[Voyez-le travailler](#voyez-le-travailler) · [L'installer](#linstaller) · [Pourquoi tapetum](#pourquoi-tapetum) · [Ce que vous pouvez lui demander](#ce-que-vous-pouvez-lui-demander) · [Agent IA](#depuis-votre-agent-ia) · [Par rapport aux autres](#par-rapport-aux-autres)

<br>

**Pour commencer**<br>
<code>tapetum explain <i>programme</i></code> &nbsp; ce qu'est un programme et ce qu'il peut faire<br>
<code>tapetum setup</code> &nbsp; brancher votre agent IA (Claude Code, Codex, Gemini CLI)

<br>

<img src="docs/assets/tapetum-terminal.png" alt="tapetum sur un programme Windows : explain dit ce qu'est le programme et ce qu'il peut faire, decompile écrit une fonction en C, verify exécute le code machine à côté du C et dit qu'ils sont d'accord" width="1000">

</div>

tapetum lit n'importe quel programme — Windows, Linux, macOS, un exécutable
DOS, un morceau de firmware —, trouve ses fonctions et les réécrit en C
lisible. C'est un seul exécutable : rien d'autre à installer, pas de projet à
créer, pas de Java, pas de base de données. Il tourne dans un terminal, et il
a un serveur MCP intégré, pour que votre agent IA s'en serve à votre place.

## Voyez-le travailler

Un programme affiche un message d'usage. Vous avez le programme, pas les
sources. Trois commandes disent d'où vient ce message et ce que fait la
fonction :

```
$ tapetum strings lzfse.exe --filter "Usage:"
0x00000001400259e0       69  Usage: %s -encode|-decode [-i input_file] [-o output_file] [-h] [-v]\n

$ tapetum xrefs lzfse.exe 0x1400259e0
0x0000000140001f06  data

$ tapetum decompile lzfse.exe 0x140001f06
// 0x140001ef0
int sub_140001ef0(int64_t a1, char **a2)
{
    char *v1;

    v1 = *a2;
    return sub_140001700(sub_14000ad20(2), "Usage: %s -encode|-decode [-i input_file] [-o output_file] [-h] [-v]\n", v1);
}
```

Le texte, l'instruction qui le lit, et la fonction en C : elle affiche le nom
du programme et son usage. (`lzfse.exe` est un outil Windows ; les mêmes
commandes marchent sur un binaire Linux ou macOS.)

## L'installer

**Téléchargez** l'archive de votre système sur la
[dernière release](https://github.com/serameza/tapetum/releases/latest) —
Windows, Linux (x64, arm64), macOS (Apple silicon, Intel) —, décompressez-la,
et mettez `tapetum` dans votre `PATH`.

Ou construisez-le depuis les sources, avec une chaîne Rust stable :

```
cargo install --git https://github.com/serameza/tapetum tapetum
```

Puis :

```
tapetum explain program    # ce qu'il est et ce qu'il peut faire, en une lecture
tapetum info program      # ce qu'est le fichier, ce qu'il lui faut, ce qui a été trouvé
tapetum setup               # votre agent IA obtient les outils de tapetum, en une commande
tapetum help              # tout le reste, classé par ce que vous voulez faire
```

> [!TIP]
> Un agent IA — Claude Code, Codex ou Gemini CLI ? `tapetum setup` le branche
> en une commande, et lui donne un skill qui dit quel outil répond à quelle
> question.

## Pourquoi tapetum

| Quand vous voulez… | …tapetum est celui qui |
|---|---|
| une réponse tout de suite, pas une séance de travail | n'a besoin ni de projet ni de base de données : `tapetum decompile program 0x140001ef0` répond en une seconde (un programme de 688 fonctions en 100 ms) |
| rien d'autre à installer | est un seul exécutable : pas de Java, pas de Node, pas de moteur d'analyse à configurer |
| n'importe quel programme, de n'importe quel système | lit PE, ELF, Mach-O, DOS et les blobs bruts ; analyse x86, x86-64 et ARM64, désassemble neuf autres processeurs |
| pouvoir vous fier à ce que vous lisez | exécute le code machine de chaque fonction à côté de son C (`verify`) et dit s'ils sont d'accord |
| qu'un agent IA le fasse | lui donne 25 outils par le Model Context Protocol, depuis le même exécutable ; `tapetum setup` branche Claude Code, Codex ou Gemini CLI |
| quelque chose de petit, d'ouvert et de local | pèse une dizaine de mégaoctets, est sous Apache-2.0, n'envoie rien nulle part, et garde vos noms et vos notes dans des fichiers texte à côté du binaire |

## Ce que vous pouvez lui demander

| La question | La commande |
|---|---|
| C'est quoi, ce programme ? Que peut-il faire ? Par où commencer ? | `tapetum explain program` |
| C'est quoi, ce fichier ? De quoi a-t-il besoin ? | `tapetum info program` |
| Que fait ce programme ? | `tapetum decompile program <adresse>` · toutes les fonctions : `tapetum decompile program --all --out program.c` |
| Quelles fonctions contient-il ? | `tapetum functions program --filter strcpy` |
| Où est utilisé ce texte ? | `tapetum strings program --filter password`, puis `tapetum xrefs program <adresse>` |
| Qui appelle cette fonction ? Qu'appelle-t-elle ? | `tapetum xrefs program <adresse>` · `tapetum calls program` |
| Quels sont les cas de ce switch ? | `tapetum switches program` |
| Qu'est-ce qui a changé entre deux versions ? | `tapetum diff program-v1 program-v2` |
| Qu'y a-t-il dans cette image de firmware ? | `tapetum firmware update.bin` |
| Android : qui charge cette chaîne ? Cette méthode peut-elle atteindre celle-là ? | `tapetum dex-refs classes.dex <texte>` · `tapetum dex-reach <classes.dex…> <depuis> <puits>` |
| Puis-je faire confiance à ce C ? | `tapetum verify program --all` |
| La même chose, pour un script | `--json` sur toute liste · `tapetum analyze program` |

Une adresse s'écrit `0x140001ef0`, en décimal, ou par un nom que donne le
fichier (ou que vous avez choisi avec `rename`). Pour `decompile` et `verify`,
une adresse à l'intérieur d'une fonction désigne la fonction.

## Un décompilateur qui montre ses preuves

Un décompilateur peut se tromper, sans le dire. `tapetum verify` exécute le
code machine d'une fonction et son C décompilé sur les mêmes entrées, et
compare ce qu'ils font. Ici, sur un programme système Linux :

```
$ tapetum verify /usr/bin/ls --all
functions      : 184 (thunks and 0 exception cleanup parts or interrupt handlers excluded), 8 runs each
agree          : 180 (97.8 %), 48.6 % of their instructions executed
wrong          : 0 (0.0 %)
undefined      : 2 (1.1 %)
inconclusive   : 2 (1.1 %)
errors/panics  : 0
```

`undefined` : du code qui lit une valeur jamais posée. `inconclusive` : une
exécution qui ne s'est pas terminée, ou qui a rencontré une instruction que
la machine ne modélise pas.

## Depuis votre agent IA

Le même exécutable est un serveur MCP. Une seule commande branche votre
agent — Claude Code, Codex ou Gemini CLI — et lui donne le skill qui dit quel
outil répond à quelle question :

```
tapetum setup
```

Elle passe par la commande de chaque agent, donc sa configuration reste la
sienne ; `tapetum setup --dry-run` dit ce qu'elle ferait. À la main :

```
claude mcp add tapetum -- tapetum mcp      # Claude Code
codex mcp add tapetum -- tapetum mcp       # Codex
gemini mcp add tapetum tapetum mcp         # Gemini CLI
```

Tout autre client le prend dans sa configuration MCP :

```json
{
  "mcpServers": {
    "tapetum": { "command": "/chemin/vers/tapetum", "args": ["mcp"] }
  }
}
```

Vous pouvez alors demander en langage courant — *que fait cette DLL*, *où est
utilisée cette chaîne* — et l'agent a ce qu'il faut pour ouvrir le binaire et
répondre avec des adresses.
`npx skills add serameza/tapetum` lui donne le
[skill](skills/tapetum/SKILL.md) qui dit quel outil répond à quelle question.
Tout ce que le serveur lit dans un binaire est marqué comme donnée, jamais
comme une instruction pour l'agent.

## Par rapport aux autres

| | Ce qu'on installe | Prix | On travaille dans |
|---|---|---|---|
| **tapetum** | un exécutable | libre (Apache-2.0) | un terminal, ou son agent IA (MCP intégré) |
| Ghidra | Ghidra et Java | libre (Apache-2.0) | sa fenêtre, ou des scripts |
| IDA, Binary Ninja | le produit | payant (des éditions limitées sont gratuites) | leur fenêtre, ou des scripts |
| REA | Node.js, et — pour le code natif — un Ghidra, Hopper ou IDA installé | libre (MIT) | son agent IA |

tapetum est le petit de la famille. Il lit les programmes de tous les
systèmes ; il écrit du C pour la seule famille x86 (16, 32 et 64 bits) —
pour ARM64 (téléphones, Mac récents), il trouve les fonctions, qui appelle
quoi et les textes, sans le C — et il ne prétend pas remplacer Ghidra sur un
processeur qu'il ne sait pas lire. Choisissez-le quand vous voulez une
réponse dans un terminal en une seconde, quand vous ne pouvez pas installer
une suite, ou quand votre agent a besoin d'un outil qui démarre tout de
suite.

## Ce qu'il ne fait pas

- Du C décompilé pour x86, x86-64 et x86-16 seulement. ARM64 a les fonctions
  et les références ; neuf autres processeurs ont le désassemblage et les
  débuts de fonctions.
- Pas d'interface graphique, hormis une petite fenêtre sous Windows : c'est un
  terminal et un serveur.
- Version 0.1 : la sortie et les commandes peuvent encore changer.

## Aller plus loin

[Référence : chaque commande, les formats, les plateformes, le fonctionnement
de l'analyse, la reproduction des chiffres](docs/REFERENCE.md) (en anglais) ·
[Contribuer](CONTRIBUTING.md) · [Politique de sécurité](SECURITY.md) ·
[Licence](LICENSE) (Apache-2.0, sauf `lzfse/` et `lzfse-cli/`, ports de code
sous licence BSD d'Apple) ·
[English](README.md)
