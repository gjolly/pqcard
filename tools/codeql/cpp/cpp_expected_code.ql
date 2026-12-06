/**
 * @name PQCARD extracted C translation units
 * @description Lists C files that CodeQL actually extracted functions from.
 * @kind problem
 * @problem.severity info
 * @id pqcard/coverage/cpp
 */
import cpp

from Function f
where
  f.getFile().getAbsolutePath().matches("%/pico-openpgp/src/openpgp/%") or
  f.getFile().getAbsolutePath().matches("%/pico-openpgp/pico-keys-sdk/src/otp/otp_esp32.c")
select f.getFile().getAbsolutePath() as file, "captured" as reason
