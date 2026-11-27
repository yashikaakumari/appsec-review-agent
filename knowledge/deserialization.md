# Software and Data Integrity Failures

Unsafe deserialization with pickle or yaml.load lets an attacker who controls the data run code.

Fix: use JSON for untrusted data. Use yaml.safe_load. Verify signatures before loading data from outside.
