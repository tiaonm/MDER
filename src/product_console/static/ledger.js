// 历史台账纯呈现函数：分组、搜索和计数不写回来源记录，不产生新的执行或安全判定。
// Pure presentation helpers: grouping does not change historical records or verdicts.
// 按已保存presentation.inspection_id归组，缺失时退回记录ID；样例排序与组时间只影响浏览。
export function groupInspections(records) {
  const groups = new Map();
  for (const record of records) {
    const view = record.presentation || {};
    const id = view.inspection_id || record.id;
    if (!groups.has(id)) groups.set(id, {
      id, title: view.inspection_title || view.title || record.title,
      method: view.method || record.method, target: record.target,
      projectKey: view.project_key || record.target || record.id,
      projectName: view.project_name || record.target || '未归类对象',
      domain: record.domain, evidenceGrade: view.evidence_grade || '证据等级未登记',
      time: view.batch_time || record.executed_at || '', records: [],
    });
    const group = groups.get(id);
    group.records.push(record);
    const time = view.batch_time || record.executed_at || '';
    if (time > group.time) group.time = time;
  }
  const sampleOrder = ['漏洞样例', '正常对照样例', '修复复测样例', '证据不足样例'];
  for (const group of groups.values()) group.records.sort((a, b) =>
    sampleOrder.indexOf(a.presentation?.sample_label) - sampleOrder.indexOf(b.presentation?.sample_label));
  return [...groups.values()].sort((a, b) => b.time.localeCompare(a.time));
}

// 筛选后仍从未筛原记录计算组分母，并显式partial，避免局部关联冒称完整样例组。
export function selectInspections(records, {domain = '', subject = '', query = ''} = {}) {
  const eligible = records.filter(record => (!domain || record.domain === domain) &&
    (!subject || (record.subject_ids || []).includes(subject)));
  const totals = new Map(groupInspections(records).map(group => [group.id, group.records.length]));
  const needle = query.trim().toLocaleLowerCase();
  return groupInspections(eligible).filter(group => !needle ||
    [group.title, group.projectName, group.method, group.target,
      ...group.records.flatMap(record => [record.presentation?.title, record.presentation?.sample_label,
        record.title, record.native_run_id, record.original_source_id, JSON.stringify(record.verdict)])]
      .join(' ').toLocaleLowerCase().includes(needle))
    .map(group => ({...group, totalRecords: totals.get(group.id), partial: totals.get(group.id) !== group.records.length}));
}

// 仅按检查组的项目展示键归类，不合并不同方法的判定或虚构统一通过率。
export function groupProjects(inspections) {
  const projects = new Map();
  for (const inspection of inspections) {
    if (!projects.has(inspection.projectKey)) projects.set(inspection.projectKey,
      {key: inspection.projectKey, name: inspection.projectName, inspections: []});
    projects.get(inspection.projectKey).inspections.push(inspection);
  }
  return [...projects.values()];
}

// 受控样例四值分布、质量观察和组件匹配分开计量；未知映射保留unmapped，不补成未发现。
export function inspectionSummary(inspection) {
  const records = inspection.records;
  const samples = records.filter(record => record.presentation?.sample_label);
  if (samples.length) {
    const counts = {finding: 0, no_finding: 0, inconclusive: 0, unmapped: 0};
    for (const record of samples) {
      const code = record.verdict?.normalized_code;
      counts[Object.hasOwn(counts, code) ? code : 'unmapped']++;
    }
    return {text: `发现 ${counts.finding} / 本方法未发现 ${counts.no_finding} / 无法判定 ${counts.inconclusive}` +
      (counts.unmapped ? ` / 未映射 ${counts.unmapped}` : ''), unit: `${samples.length} 个受控样例`, counts};
  }
  const record = records[0];
  const raw = record?.verdict?.raw;
  if (record?.domain === 'quality') return {text: '观察报告 · 未作正式判定', unit: '1 次历史运行'};
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const total = Object.values(raw).reduce((sum, value) => sum + (Number.isInteger(value) ? value : 0), 0);
    return {text: Object.entries(raw).map(([key, count]) => `${key} ${count}`).join(' / '), unit: `${total} 个组件匹配项`};
  }
  return {text: typeof raw === 'string' ? raw : '结论未登记', unit: `${records.length} 条来源记录`};
}
