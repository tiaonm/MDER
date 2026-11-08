# D盘临时执行与恢复归档

入口仍为项目根Run-Semantic-Acceptance.cmd。临时数据使用D:/SecurityRuns/<工作区身份>/<run-UUID>/tmp，结束核清资源与证据后仅删本轮lease；失败/未知保留。C上的日志、报告、输入与数据库是耐久材料，不是临时缓存。C与D各保留2GiB，原4GiB内存及单文件5秒不变。

历史ZIP另在D:/ProjectArchives/quality-security-workspace/legacy-recovery-20261031/unpacked-recovery.zip，永久保留，不被临时清理删除；其原地址与SHA见runtime/maintenance/cold-files/unpacked-recovery-20261031.json。

在项目根PowerShell运行下面默认只核验、不恢复：

```powershell
& .\tools\maintenance\Restore-ColdFile.ps1
# 确实需要原路径且C盘有2GiB+276.8MiB余量时才恢复；不同内容不覆盖。
& .\tools\maintenance\Restore-ColdFile.ps1 -Execute
```

完整本轮证据见实施记录/D132_D盘临时执行与安全清理.md和runtime/d132/CHECKPOINT.json。不要重新运行历史cleanup.py/delete.ps1，也不要手动整盘删除SecurityRuns或ProjectArchives。
