# Reporting a security issue

Contact the [repository owner](https://github.com/jayasimha-reddy-code) through a private channel. Keep vulnerability details and affected data out of public issues and pull requests.

Include the affected commit, the relevant component or API route, the impact you observed, and the conditions needed to reproduce it. Remove tokens, credentials, and real network data from any attachments.

## Running TriageLattice

Bind the local demo to `127.0.0.1`. Before using the service on a shared network, replace the seeded credentials and review authentication, HTTPS, CORS, and frame settings. The [deployment checklist](docs/SECURITY.md#14-secure-deployment-checklist) covers those settings. The [safety model](docs/SAFETY-MODEL.md) describes the simulated executor and the audit log's limits.
