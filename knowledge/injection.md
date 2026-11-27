# Injection

Injection happens when user input is treated as code or as part of a command or SQL query. Examples are eval, exec, a shell command and a SQL query built from strings.

Fix: use parameterized SQL queries. Pass subprocess arguments as a list without a shell. Replace eval with ast.literal_eval or a strict parser. Validate input against an allow list.
