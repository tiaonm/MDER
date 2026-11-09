// 固定解析器只读取 JSON 中的源码文本；从不 require/import/eval 用户项目。
import fs from 'node:fs';
import { parse } from '../../../tools/vendor/acorn-8.15.0/package/dist/acorn.mjs';

const MAX_FILES = 128, MAX_FILE = 262144, MAX_INPUT = 4194304;
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
if (input.schema !== 'e24-js-parser-input/1' || !Array.isArray(input.files) || input.files.length > MAX_FILES) {
  throw new Error('parser_input_contract');
}
let total = 0;
const result = {schema: 'e24-js-parser-output/1', parser: 'acorn/8.15.0', files: []};
for (const row of input.files) {
  if (typeof row.path !== 'string' || typeof row.source !== 'string') throw new Error('parser_row_contract');
  const count = Buffer.byteLength(row.source, 'utf8');
  total += count;
  if (count > MAX_FILE || total > MAX_INPUT) throw new Error('parser_source_budget');
  // Acorn 的 start/end 是 JS UTF-16 单元。代理对中间位置不是原字节边界，明确置空拒绝。
  const offsets = new Array(row.source.length + 1);
  let u16 = 0, byte = 0;
  offsets[0] = 0;
  for (const char of row.source) {
    if (char.length === 2) offsets[u16 + 1] = null;
    u16 += char.length;
    byte += Buffer.byteLength(char, 'utf8');
    offsets[u16] = byte;
  }
  try {
    const mode = row.path.endsWith('.cjs') ? 'script' : 'module';
    let tree;
    try {
      tree = parse(row.source, {ecmaVersion: 2024, sourceType: mode, allowHashBang: true});
    } catch (first) {
      if (row.path.endsWith('.mjs') || mode === 'script') throw first;
      // .js 未给 package runtime 条件；第二语法候选仅为静态 script，绝不运行模块钩子。
      tree = parse(row.source, {ecmaVersion: 2024, sourceType: 'script', allowHashBang: true});
    }
    const pending = [tree];
    while (pending.length) {
      const value = pending.pop();
      if (value === null || typeof value !== 'object') continue;
      if (typeof value.type === 'string' && Number.isInteger(value.start) && Number.isInteger(value.end)) {
        if (!Number.isInteger(offsets[value.start]) || !Number.isInteger(offsets[value.end])) throw new Error('utf16_boundary_unknown');
        value.start_byte = offsets[value.start];
        value.end_byte = offsets[value.end];
      }
      // JSON 会把 Infinity 静默变 null、RegExp 变 {}；必须先显式撤有限 scalar 身份。
      if (value.type === 'Literal' && typeof value.value === 'number' && !Number.isFinite(value.value)) {
        value.unsupported_nonfinite_literal = true;
        value.value = {unsupported_nonfinite_literal: true};
      }
      if (value.type === 'Literal' && value.regex) {
        value.unsupported_regexp_literal = true;
        value.value = {unsupported_regexp_literal: true};
      }
      if (value.type === 'Literal' && typeof value.value === 'bigint') {
        value.unsupported_bigint_literal = true;
        value.value = {unsupported_bigint_literal: value.value.toString()};
      }
      // 合法 JS 的转义可产生不可 UTF-8 编码的 lone surrogate 值；原源码/范围不变。
      // 它不能冒充 E 的 plainstr，也不能改成 null 使默认参数错误获得已知值。
      if (value.type === 'Literal' && typeof value.value === 'string' && /[\uD800-\uDFFF]/u.test(value.value)) {
        value.unsupported_string_surrogate = true;
        value.value = {unsupported_string_surrogate: true};
      }
      if (value.type === 'TemplateElement' && typeof value.value?.cooked === 'string' &&
          /[\uD800-\uDFFF]/u.test(value.value.cooked)) {
        value.unsupported_string_surrogate = true;
        value.value.cooked = {unsupported_string_surrogate: true};
      }
      for (const child of Object.values(value)) {
        if (Array.isArray(child)) pending.push(...child);
        else if (child && typeof child === 'object') pending.push(child);
      }
    }
    result.files.push({path: row.path, status: 'parsed', tree});
  } catch (error) {
    const pos = Number.isInteger(error.pos) ? error.pos : null;
    result.files.push({path: row.path, status: 'unknown', reason: 'parse_error',
      detail: String(error.message), pos_utf16: pos, pos_byte: pos === null ? null : offsets[pos]});
  }
}
// BigInt 的 JSON 表示不能伪装普通 Number；保留标记，由有限算法记不支持。
process.stdout.write(JSON.stringify(result, (_key, value) => {
  if (typeof value === 'bigint') return {unsupported_bigint_literal: value.toString()};
  if (typeof value === 'number' && !Number.isFinite(value)) return {unsupported_nonfinite_literal: true};
  if (typeof value === 'string' && /[\uD800-\uDFFF]/u.test(value)) return {unsupported_string_surrogate: true};
  return value;
}));
