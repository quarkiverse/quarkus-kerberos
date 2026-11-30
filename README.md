# Quarkus - Kerberos
<!-- ALL-CONTRIBUTORS-BADGE:START - Do not remove or modify this section -->
[![All Contributors](https://img.shields.io/badge/all_contributors-3-orange.svg?style=flat-square)](#contributors-)
<!-- ALL-CONTRIBUTORS-BADGE:END -->

[![Version](https://img.shields.io/maven-central/v/io.quarkiverse.kerberos/quarkus-kerberos?logo=apache-maven&style=flat-square)](https://search.maven.org/artifact/io.quarkiverse.kerberos/quarkus-kerberos)

_Add Kerberos authentication support to Quarkus for HTTP requests_

This project extends Quarkus HTTP security and adds support for [Kerberos](https://www.kerberos.org/software/tutorial.html). 
It supports the [Negotiate](https://datatracker.ietf.org/doc/html/rfc4559) authentication request flow.

To get started, add the dependency:

```xml
<dependency>
    <groupId>io.quarkiverse.kerberos</groupId>
    <artifactId>quarkus-kerberos</artifactId>
</dependency>
```

For more details, check the complete [documentation](https://quarkiverse.github.io/quarkiverse-docs/quarkus-kerberos/dev/index.html).

## Compatibility

Quarkus Kerberos provides different version streams:

| Quarkus           | Quarkus OIDC Proxy |
|-------------------|--------------------|
| >=3.40.x, < 4.x   | 2.5.0              |
| >=4.x             | >=3.0.0            |

Currently, while it remains an experimental extension, it uses a minor version to differentiate between different streams.

Use the latest version of the corresponding stream, [the list of versions is available on Maven Central](https://search.maven.org/artifact/io.quarkiverse.kerberos/quarkus-kerberos).

## Contributors ✨

Thanks goes to these wonderful people ([emoji key](https://allcontributors.org/docs/en/emoji-key)):

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tr>
    <td align="center"><a href="https://github.com/cescoffier"><img src="https://avatars.githubusercontent.com/u/402301?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Clement Escoffier</b></sub></a><br /><a href="https://github.com/quarkiverse/quarkus-kerberos/commits?author=cescoffier" title="Code">💻</a> <a href="#maintenance-cescoffier" title="Maintenance">🚧</a></td>
    <td align="center"><a href="https://github.com/sberyozkin"><img src="https://avatars.githubusercontent.com/u/467639?v=4?s=100" width="100px;" alt=""/><br /><sub><b>sberyozkin</b></sub></a><br /><a href="https://github.com/quarkiverse/quarkus-kerberos/commits?author=sberyozkin" title="Code">💻</a> <a href="#maintenance-sberyozkin" title="Maintenance">🚧</a></td>
    <td align="center"><a href="https://github.com/stuartwdouglas"><img src="https://avatars.githubusercontent.com/u/328571?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Stuart Douglas</b></sub></a><br /><a href="https://github.com/quarkiverse/quarkus-kerberos/commits?author=stuartwdouglas" title="Code">💻</a> <a href="#maintenance-stuartwdouglas" title="Maintenance">🚧</a></td>
    <td align="center"><a href="https://github.com/gsmet"><img src="https://avatars.githubusercontent.com/u/1279749?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Guillaume Smet</b></sub></a><br /><a href="https://github.com/quarkiverse/quarkus-kerberos/commits?author=gsmet" title="Code">💻</a> <a href="#maintenance-gsmet" title="Maintenance">🚧</a></td>
    <td align="center"><a href="https://github.com/matheuslealpa"><img src="https://avatars.githubusercontent.com/u/67801651?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Matheus Leal</b></sub></a><br /><a href="https://github.com/quarkiverse/quarkus-kerberos/commits?author=matheuslealpa" title="Code">💻</a></td>
    <td align="center"><a href="https://github.com/cmtoan"><img src="https://avatars.githubusercontent.com/u/145227498?v=4?s=100" width="100px;" alt=""/><br /><sub><b>Chu Minh Toan</b></sub></a><br /><a href="https://github.com/quarkiverse/quarkus-kerberos/commits?author=cmtoan" title="Code">💻</a></td>
  </tr>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind welcome!
