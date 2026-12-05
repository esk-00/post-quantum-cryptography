# Post-Quantum Cryptography

Learning and implementation projects for Post-Quantum Cryptography (PQC).


# Post-Quantum Cryptography

A personal research and implementation repository focused on Post-Quantum Cryptography (PQC).

This repository explores post-quantum cryptographic algorithms, their implementation, performance, and practical applications.

## Research Areas

### Post-Quantum Cryptography
- ML-KEM (FIPS 203)
- ML-DSA (FIPS 204)
- SLH-DSA (FIPS 205)

### Classical Cryptography
- RSA
- Elliptic Curve Cryptography (ECC)

### Hybrid Cryptography
- Hybrid key exchange combining classical and post-quantum cryptography
- Practical migration strategies toward post-quantum security

### Experiments & Benchmarks
- Performance comparisons
- Key and ciphertext size analysis
- Computational resource evaluation
- Security-related experiments

## Project Structure

```text
post-quantum-cryptography/
├── README.md
├── .gitignore
├── requirements.txt
├── pqc/
│   └── kem/
│       └── ml_kem.py
├── classical/
├── hybrid/
├── benchmarks/
├── tests/
└── docs/
```

## Environment

| Component | Version / Configuration |
|---|---|
| OS | Windows 11 |
| Python | 3.12 |
| Git | Installed |
| Visual Studio Build Tools | 2026 |
| MSVC | C/C++ Build Tools |
| Windows SDK | Windows 11 SDK |
| CMake | 4.5.1 |
| liboqs-python | 0.16.0.2 |

## Installation

### 1. Requirements

- Windows 11
- Python 3.12
- Git
- CMake
- Visual Studio Build Tools

### 2. Install Visual Studio Build Tools

The `liboqs-python` package provides Python bindings for `liboqs`, a native C library implementing post-quantum cryptographic algorithms.

Depending on the installation method, native C/C++ components may need to be compiled.

Visual Studio Build Tools provides the required Windows development environment.

1. Download [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/).
2. Open Visual Studio Installer.
3. Select **Desktop development with C++**.
4. Confirm the following components are installed:
   - MSVC C++ x64/x86 Build Tools
   - Windows 11 SDK
   - C++ CMake tools for Windows
5. Install the selected components.

### 3. Install CMake

Download and install CMake from the [official website](https://cmake.org/download/).

### 4. Clone the repository

```powershell
git clone https://github.com/esk-00/post-quantum-cryptography.git
cd post-quantum-cryptography
```

### 5. Create a virtual environment

```powershell
python -m venv .venv
```

### 6. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### 7. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

### 8. Verify installation

```powershell
python -c "import oqs; print('liboqs loaded successfully')"
```

If the following message appears, the Python binding has been loaded successfully.

```text
liboqs loaded successfully
```

## Technologies

- Python
- liboqs
- liboqs-python
- C / C++
- CMake
- Git

## Disclaimer

This repository is intended for educational and research purposes.

Implementations and experiments are not necessarily suitable for production use.
