\# AVPCM-ZT



\*\*Automated Vulnerability Patch Compliance Management Framework for Zero Trust Networks\*\*



AVPCM-ZT is a Python-based platform designed to automate vulnerability assessment, patch deployment, compliance verification, and security reporting within a Zero Trust environment.



The platform consists of a centralized FastAPI server and lightweight endpoint agents that securely communicate through authenticated, server-driven workflows. Endpoint agents perform software inventory, vulnerability scanning, patch installation, and compliance checks, while the server manages orchestration, policy enforcement, reporting, and audit logging.



\---



\## Features



\- Secure device enrollment

\- Software inventory collection

\- CVE vulnerability detection

\- Automated patch deployment

\- Patch verification

\- Endpoint compliance assessment

\- NDPA compliance reporting

\- Tenant isolation

\- Audit logging

\- Administrator dashboard

\- Device grouping and policy management



\---



\## Architecture



```

&#x20;                 +----------------------+

&#x20;                 |   Admin Dashboard    |

&#x20;                 +----------+-----------+

&#x20;                            |

&#x20;                            |

&#x20;                 +----------v-----------+

&#x20;                 |    FastAPI Server    |

&#x20;                 |  Policy Management   |

&#x20;                 |  Job Orchestration   |

&#x20;                 |  Compliance Engine   |

&#x20;                 +----------+-----------+

&#x20;                            |

&#x20;                 +----------v-----------+

&#x20;                 |     PostgreSQL       |

&#x20;                 +----------+-----------+

&#x20;                            |

&#x20;        --------------------------------------------

&#x20;        |                    |                     |

+--------v--------+  +--------v--------+  +--------v--------+

| Endpoint Agent  |  | Endpoint Agent  |  | Endpoint Agent  |

+-----------------+  +-----------------+  +-----------------+

```



\---



\## Technology Stack



\### Backend



\- Python

\- FastAPI

\- SQLAlchemy

\- PostgreSQL

\- Alembic



\### Endpoint Agent



\- Python

\- Windows Registry

\- winget



\### Security



\- Zero Trust Architecture

\- HMAC-based device provisioning

\- Bcrypt password hashing

\- Session-based authentication



\### Development



\- Git



\---



\## Project Structure



```

AVPCM-ZT

│

├── agent/            # Endpoint agent

├── server-api/       # FastAPI backend

├── docs/             # Documentation

├── infra/            # Infrastructure configuration

├── alembic/          # Database migrations

└── README.md

```



\---



\## Current Capabilities



\- Secure endpoint enrollment

\- Server-driven job execution

\- Software inventory collection

\- Vulnerability detection using a local CVE dataset

\- Automated patch deployment

\- Patch verification

\- Compliance validation

\- Audit logging

\- Multi-tenant support

\- Administrative dashboard



\---



\## Project Status



🚧 \*\*Active Development\*\*



Planned improvements include:



\- Linux endpoint agent

\- Docker deployment

\- Live CVE feed synchronization

\- Role-Based Access Control (RBAC)

\- Expanded compliance policies



\---



\## License



This project is developed for academic and research purposes.

