# Authentication Failures and Secrets Management

A hardcoded secret, password, API key or token in source code can be read by anyone with access to the repository.

Fix: move the secret to environment variables or a vault such as Azure Key Vault. Rotate any secret that was committed. Add secret scanning to the CI pipeline.
