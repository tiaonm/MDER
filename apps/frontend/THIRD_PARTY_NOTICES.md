# 第三方依赖与来源说明

本文件记录本轮实际锁定的包、来源和包内许可声明，不作许可适用性的法律判断。运行时使用本地构建产物，无运行时CDN。

| 包 | 锁定版本 | 包内许可声明 | 上游 |
| --- | --- | --- | --- |
| `react` | `19.3.1` | MIT | [react](https://github.com/facebook/react) |
| `react-dom` | `19.3.1` | MIT | [react](https://github.com/facebook/react) |
| `scheduler` | `0.28.0` | MIT | [react](https://github.com/facebook/react) |
| `gsap` | `3.15.0` | GreenSock Standard License（包元数据指向官方条款） | [GSAP](https://github.com/greensock/GSAP) |
| `@gsap/react` | `2.1.2` | GreenSock Standard License（包元数据指向官方条款） | [react](https://github.com/greensock/react) |
| `esbuild` | `0.28.2` | MIT；仅构建时使用 | [esbuild](https://github.com/evanw/esbuild) |
| `@esbuild/win32-x64` | `0.28.2` | MIT；本机锁定构建二进制 | [esbuild](https://github.com/evanw/esbuild) |

## 锁定下载来源

正式`package-lock.json`中的`resolved`使用`https://registry.npmjs.org/`，每个锁定包另含npm完整性摘要。首次准备时曾受到既有npm镜像配置影响；该准备锁已另存`_work/d10/package-lock.mirror-preparation.json`，不作为正式依赖来源或正式构建锁。最终来源以随包锁文件为准；不修改全局npm配置。

## GreenSock声明

`gsap` 3.15.0的包元数据写明：`Standard 'no charge' license: https://gsap.com/standard-license.`；包README声明Copyright (c) 2008–2026, GreenSock。`@gsap/react` 2.1.2的包元数据为`SEE LICENSE AT https://gsap.com/standard-license`，发行文件头保留GreenSock版权与条款引用。两包没有随包独立LICENSE正文文件；不把它们标成MIT。完整条款见[GreenSock官方许可](https://gsap.com/standard-license)。

构建使用`legalComments: linked`，发行包保留`materials.js.LEGAL.txt`中的上游注释。技能仓库`greensock/gsap-skills`的MIT许可仅适用于技能文档，不能替代GSAP库许可。项目内应用技能固定提交`aed9cfd3277740755f6bfc1155c7aa645403b760`。

## React／ReactDOM／Scheduler：MIT正文

下文来自本轮安装包中的`react/LICENSE`；ReactDOM和Scheduler包保留同一许可及版权所有者声明。

MIT License

Copyright (c) Meta Platforms, Inc. and affiliates.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## esbuild：MIT正文

下文来自本轮安装包中的`esbuild/LICENSE.md`；其锁定平台二进制包的包元数据声明MIT。

MIT License

Copyright (c) 2020 Evan Wallace

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## 本地许可来源摘要

| 来源文件 | SHA256 |
| --- | --- |
| `react/LICENSE` | `da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93` |
| `react-dom/LICENSE` | `da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93` |
| `scheduler/LICENSE` | `da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93` |
| `gsap/package.json` | `85cc13e31f7a3cd124b587a40f545f265f47d0dfb9a556bb122d70fc0fca3459` |
| `gsap/README.md` | `66a79667b0538b19634b5a000a9a3debe588c98d390424e73e5d4de847270828` |
| `@gsap/react/package.json` | `f4cb3e4788c47a4789b201d47b2d59d392fa2b90e89c406074ec0eedad43602a` |
| `@gsap/react/dist/index.js` | `62d7c79ded7ec7e32b21156cb999b20ec925410cffcdabbacac965d32f997018` |
| `esbuild/LICENSE.md` | `b40ec5baec7bb34fa5b1c09521fa3cd52d5fad7adafed74932a2010d3612a681` |
