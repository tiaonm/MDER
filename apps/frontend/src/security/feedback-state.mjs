// 预览属于准确运行、源码和行范围；不要只靠Effect稍后清空旧state来保证提交身份。
export function currentRegionPreview(preview,{runId,resultSha,path,start,end}){
  if(!preview||preview.source_run_id!==runId||preview.source_sha256!==resultSha||
    preview.locator?.kind!=='region'||preview.locator.index!==null||!Array.isArray(preview.references)||preview.references.length!==1)return false;
  const lo=Number(start),hi=Number(end),ref=preview.references[0];
  return Number.isInteger(lo)&&Number.isInteger(hi)&&lo>0&&hi>=lo&&hi-lo<20&&
    ref?.path===path&&ref.start_line===lo&&ref.end_line===hi;
}
