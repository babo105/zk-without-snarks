# ZK without SNARKs

**How can we prove "ZK-like" statements without SNARKs/STARKs?**

This project demonstrates four practical patterns built on BLS primitives that enable zero-knowledge-like proofs without universal SNARKs or STARKs. Every demo includes live TypeScript implementation, WASM-based helper APIs, negative tests, and detailed explanations.

## 🎯 Project Goals

Demonstrating "lightweight ZK" solutions for scenarios where:
- Universal zk-SNARK/STARK systems are not needed
- Specific cryptographic primitives are sufficient
- Efficiency and simplicity matter more than full generality
- Auditability and educational value are priorities

## 📚 Demo Overview

### Demo A: BLS Signatures and Aggregation
**File:** `src/demos/demo-a.ts`

**What it demonstrates:**
- Multi-party BLS signature generation and aggregation
- Randomized Proof-of-Knowledge (PoK) of signature
- Zero-knowledge authentication without revealing secrets
- Security testing against message tampering

**Practical applications:**
- Blockchain consensus protocols (Ethereum 2.0)
- Multi-signature cryptocurrency wallets
- Anonymous authentication systems
- Certificate aggregation in PKI systems

**Run:**
```bash
npm run demo:a
```

**Expected output:**
- `[A1] individual signatures = true` (all individual signatures valid)
- `[A2] aggregateVerifyNoCheck = true` (valid aggregation)
- `[A3] PoK-of-signature = true` (valid zero-knowledge proof)
- `[A4] aggregateVerifyNoCheck (tampered) = false` (security preserved)

### Demo B: Bilinear Accumulator
**File:** `src/demos/demo-b.ts`

**What it demonstrates:**
- Cryptographic accumulator construction using bilinear pairings
- Set membership proof without revealing the entire set
- Witness generation and pairing-based verification
- Privacy-preserving authentication

**Practical applications:**
- Anonymous credentials (proving membership without revealing identity)
- Revocation systems (efficient certificate/key revocation handling)
- Blockchain privacy (hidden set membership in transactions)
- Access control (proving authorization without revealing full permission lists)

**Run:**
```bash
npm run demo:b
```

**Expected output:**
- `[B] membership check = true` (element 22 is in set {11, 22, 33})
- `[B] membership check (wrong a) = false` (element 44 is not in set)

### Demo C: Mini-KZG Polynomial Commitments
**File:** `src/demos/demo-c.ts`

**What it demonstrates:**
- KZG (Kate-Zaverucha-Goldberg) polynomial commitment scheme
- Trusted setup ceremony simulation
- Polynomial evaluation proof generation and verification
- Cryptographic polynomial arithmetic

**Practical applications:**
- Data availability proofs in blockchain scaling
- Verifiable secret sharing schemes
- Private information retrieval systems
- Proof-of-retrievability (PoR) systems
- Verifiable computation delegation

**Run:**
```bash
npm run demo:c
```

**Expected output:**
- `[C] eval proof check = true` (valid evaluation proof)
- `[C] eval proof check (wrong eval) = false` (wrong evaluation rejected)

### Demo D: Watcher/Naysayer Simulator
**File:** `src/demos/demo-d.ts`

**What it demonstrates:**
- Automated proof verification system
- Mass validation of good and bad claims
- Dispute resolution mechanism
- Anomaly detection and reporting

**Practical applications:**
- Blockchain monitoring and dispute resolution
- Automated audit systems
- Fraud detection in cryptographic proofs
- Quality assurance in decentralized networks
- Proof-of-liability (PoL) verification systems

**Run:**
```bash
npm run demo:d
```

**Expected output:**
- `[D] Watcher evaluation = true` (valid claim accepted)
- `[D] Naysayer dispute = true` (invalid claim successfully disputed)

## 🛠 Installation and Usage

### Prerequisites
- Node.js >= 20
- npm or yarn

### Installation
```bash
# Clone project and install dependencies
npm install

# TypeScript and development tools
npm i -D typescript tsx @types/node eslint @typescript-eslint/parser @typescript-eslint/eslint-plugin eslint-config-prettier prettier husky lint-staged
```

### Running demos
```bash
# Run all demos in sequence
npm run demo:a
npm run demo:b
npm run demo:c
npm run demo:d

# Code quality checks
npm run lint
npm run typecheck
npm run format
```

## 🏗 Architecture

```
src/
├── demos/           # Main demo implementations
│   ├── demo-a.ts   # BLS signatures & aggregation
│   ├── demo-b.ts   # Bilinear accumulators
│   ├── demo-c.ts   # KZG polynomial commitments
│   └── demo-d.ts   # Watcher/Naysayer patterns
└── helpers/        # Cryptographic wrapper APIs
    └── bls-helper.ts
```

### Cryptographic Foundations
- **BLS12-381 elliptic curve** - Modern, secure pairing-friendly curve
- **Bilinear pairings** - e: G1 × G2 → GT pairing function
- **Hash-to-curve** - Secure message → curve element mapping
- **WASM backend** - High-performance native cryptographic operations

## 📖 Educational Value

### Content for
Every demo is thoroughly documented in English, suitable for:
- **Students**: Step-by-step explanations with mathematical foundations
- **Developers**: Production-ready code patterns and best practices
- **Researchers**: In-depth analysis of cryptographic primitives

### Modular Learning Path
1. **Demo A**: Understanding basic BLS signatures and aggregation
2. **Demo B**: Mastering advanced accumulator techniques
3. **Demo C**: Studying polynomial commitment schemes
4. **Demo D**: System-level audit and dispute resolution solutions

## 🛡 Security Considerations

### ⚠️ Educational Code Only
This project serves **educational and demonstration purposes only**:

- **DO NOT use in production** without security audit
- Trusted setup ceremonies are simplified
- RNG and cryptographic parameters are not production-ready
- Missing timing attack protections

### For Secure Usage
Production use requires:
- Full security audit
- Proper trusted setup ceremony
- Appropriate RNG and entropy handling
- Side-channel attack protection
- Formal verification

## 🎯 Decision Tree: When Is "Lightweight ZK" Enough?

### Use BLS/KZG/Accumulator solutions when:
✅ **Specific use case**: Well-defined cryptographic need
✅ **Performance critical**: Low latency and high throughput required
✅ **Simplicity matters**: Less complexity, easier to audit
✅ **Batch operations**: Handling large volumes of similar proofs
✅ **Mobile/IoT**: Limited computational resources

### Switch to universal ZK systems when:
❌ **General computation**: Proving arbitrary computations
❌ **Frequent changes**: Protocol logic changes often
❌ **Complex constraints**: Complicated mathematical operations
❌ **Interoperability**: Compatibility with other ZK systems needed
❌ **Recursive proofs**: Proof-of-proof constructions required

## 🚀 Take-Home Results

At the end of the project, participants receive:

### 💻 Code Samples
- **4 working demos** with complete TypeScript implementation
- **Modular helpers** with reusable cryptographic wrappers
- **Configuration templates** for various deployment scenarios
- **Test scenarios** with positive and negative test cases

### 📋 Practical Guides
- **Integration guide** for embedding into existing systems
- **Performance benchmarks** for different use cases
- **Security checklist** before production deployment
- **Troubleshooting guide** with common problem solutions

### 🏗 Application Areas
- **Proof-of-Reserve (PoR)** systems
- **Proof-of-Liability (PoL)** solutions
- **Authorization verification** systems
- **Watcher-based audit** infrastructure
- **Privacy-preserving authentication**

## 🔧 Development Guidelines

### Code Style
- **Tabs** usage (tabWidth=4)
- **printWidth=120** for better readability
- **Strict TypeScript** checks in all files
- **Comprehensive English comments** for educational purposes

### Quality Assurance
- **ESLint + Prettier** automatic formatting
- **Husky hooks** for commit quality checks
- **Type safety** with strict TypeScript configuration
- **Educational documentation** for all complex operations

---
**Warning**: This implementation serves educational purposes only. Full security audit required before production use!
