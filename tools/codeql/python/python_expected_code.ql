/**
 * @name PQCARD extracted Python modules
 * @description Lists Python modules that CodeQL actually extracted.
 * @kind problem
 * @problem.severity info
 * @id pqcard/coverage/python
 */
import python

from Module m
where m.getFile().getAbsolutePath().matches("%/host/%")
select m.getFile().getAbsolutePath() as file, "captured" as reason
