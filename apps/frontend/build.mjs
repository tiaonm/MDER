// 构建主产品与安全工作台两组同源资源；编辑源码不会自动重建src/product_console/static。
// 输出为压缩ES module及独立许可说明；metafile记录输入来源，不是目标测试或安全验收。
import {build} from 'esbuild';
import {mkdir, writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

// 以构建脚本自身定位目录，不依赖调用者当前工作目录，避免输出到错误工程。
const root = path.dirname(fileURLToPath(import.meta.url));
// 源码随产品包迁至src；从apps/frontend明确定位输出，不在旧根路径重建第二份资源。
const outdir = path.resolve(root, '../../src/product_console/static');
await mkdir(outdir, {recursive:true});
const result = await build({
  absWorkingDir:root,
  // 两个入口独立打包；materials包含工作台接线，security承载安全侧页面，运行时不依赖CDN。
  entryPoints:{materials:'src/main.jsx',security:'src/security/main.jsx'},
  bundle:true,
  outdir,
  format:'esm',
  target:['es2022'],
  jsx:'automatic',
  minify:true,
  sourcemap:false,
  metafile:true,
  // 保留库许可到关联文件，压缩构建不能把第三方许可一并丢弃。
  legalComments:'linked',
  loader:{'.glsl':'text'},
  define:{'process.env.NODE_ENV':'"production"'},
});
// 构建元数据只描述这一轮输入输出；是否已实际执行构建另以原始命令回执为准。
await writeFile(path.join(root, 'build-meta.json'), JSON.stringify(result.metafile,null,2)+'\n');
console.log('Built same-origin materials and security workbenches.');
