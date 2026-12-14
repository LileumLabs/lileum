# Lileum

**A modular, hypercube-based zero-knowledge proof system.**

Lileum is a Rust-based proof system designed for flexibility in circuit construction, arithmetization, and cryptographic commitments. It provides a high-level circuit-building API with witness generation, composable circuits, and user-defined custom gates of arbitrary degree. Folding is supported to combine instances of a circuit before producing a final proof.

**[Lileum Developer Portal ↗](https://lileum.io)**  
Technology, research and resources for developers.

**[Lileum Labs Website ↗](https://lileum-labs.com)**  
Enterprise solutions, business applications and strategic partnerships.

### Capabilities

- [x] Generic over fields and homomorphic commitment schemes.
- [x] Circuit-level, user-defined custom gates of arbitrary degree.
- [x] Folding.
- [x] High-level Rust API for circuit construction and witness generation.
- [x] Generic and composable circuits.
- [x] Compact codebase with minimal dependencies.
- [ ] Private recursion (IVC).
- [ ] Public recursion (potentially PCD).
- [ ] Lookups and lookup gates.

[Introduction](#introduction) · [Features](#features) · [Benchmarks](#benchmarks) · [Design considerations](#design-considerations) · [Q&A](#qa) · [Licensing](#licensing)

## Introduction

Lileum implements an argument of knowledge for arithmetic circuits.

While digital circuits operate on bits using gates such as AND and OR, arithmetic circuits operate on field elements (such as naturals modulo a prime) using arithmetic gates such as addition and multiplication.

An arithmetic circuit consists of a set of variables connected by gates and subject to constraints. Lileum enables the prover to demonstrate knowledge of an assignment of values to these variables such that all constraints are satisfied, without revealing the private values themselves.

For example, consider the following circuit:

$$x - 3 = 0$$

Given $x = 3$, the prover can demonstrate knowledge of a satisfying assignment without explicitly revealing the value of $x$. In this case, the witness is $3$.

Now consider:

$$x^2 + 1 = 0$$

If no satisfying witness exists in the underlying field, the prover cannot demonstrate knowledge of one.

Now consider the following circuit, assuming that a solution exists:

$$x^6 - 1 + x^5 = 0$$

However, without knowledge of a solution, the prover cannot produce a valid proof. Existence alone is not sufficient; knowledge is required.

### Applications

#### Example 1 – Proving that a number is a square

Suppose a private number $X$ is a square. A straightforward way to demonstrate this would be to disclose $X$ and a value $w$ such that $X = w^2$. However, this would reveal the value of $X$.

Is it possible to prove that $X$ is a square without revealing its value?

#### Example 2 – Verifiable Fibonacci computation

Consider the Fibonacci sequence:

$$
\begin{aligned}
\mathrm{fib}(0) &= 0 \\
\mathrm{fib}(1) &= 1 \\
\mathrm{fib}(i+2) &= \mathrm{fib}(i) + \mathrm{fib}(i+1)
\end{aligned}
$$

The value of $\mathrm{fib}(1000)$ is not secret and can be computed by anyone, but doing so requires computational effort. It may therefore be useful to delegate the computation to another party.

Can the prover demonstrate that $\mathrm{fib}(1000) = X$ without requiring the verifier to repeat the entire computation?

#### Example 3 – Confidential bank balance verification

Suppose a bank account balance is USD 31.

Is it possible to prove that the balance is at least USD 30 without disclosing its exact value?

### Getting started

All three questions have an affirmative answer and follow the same general approach:

1. Create a circuit representing the statement, or a family of statements of which the statement in question is a particular instance.
2. Generate a circuit key using Lileum.
3. Produce a proof using the circuit key.
4. Verify the proof using the key.

Complete examples are available in [lilium/examples/](./lilium/examples/).

#### Creating a circuit

A circuit is simply a type implementing the `Circuit` trait. It can be implemented for a particular field or generically.

```rust
pub trait Circuit<F: Field, const IN: usize, const OUT: usize> {
    fn circuit<V: Val, C: ConstraintSystem<F, V>>(
        cs: &mut C,
        public_input: [Var<V>; IN],
    ) -> ([Var<V>; OUT], ());
}

struct MyCircuit;

impl<F: Field> Circuit<F> for MyCircuit {
  ...
}

```

The simplified trait above illustrates the circuit interface. A circuit receives input variables and an implementation of `ConstraintSystem`. The constraint system (`cs`) is used to introduce variables and define the gates and constraints connecting them. The returned variables constitute the public output.

### Proving and verifying

Once a circuit has been defined, a circuit key can be generated and used to produce and verify proofs.

```rust
fn main() {
    use field_and_pcs::{Fr, FrScheme};

    let circuit_key: CircuitKey<Fr, MyCircuit, FrScheme, 0> = CircuitKey::new();

    let inputs = [];

    let (instance, proof, _output) = circuit_key.prove_from_inputs(inputs);

    let instance: LcsInstance<Fr, FrScheme, 0> = instance;
    let proof: Proof<Fr, FrScheme> = proof;

    assert!(circuit_key.verify(instance, proof));
    println!("verification successful");
}
```

#### Example 1 – Proving that a number is a square – Implementation

To prove that $x$ is a square, it is necessary to prove that there exists a value $w$ such that $w^2 = x$, without revealing either value.

The following is a simplified implementation:

```rust
fn circuit<V, C>(
    cs: &mut C,
    []: [Var<V>; 0],
) {
    let x = cs.free_variable(|_, _| my_number());
    let w = cs.free_variable(|_, _| my_number::<F>().sqrt().expect("not square"));

    let w_square = cs.square(w);

    cs.assert_equals(x, w_square);
}
```

The circuit introduces two free variables, assigned the values $x$ and $w$, respectively. A square gate computes $w^2$, and an equality gate enforces $w^2 = x$.

#### Example 2 – Verifiable Fibonacci computation – Implementation

In this example, succinctness is more relevant than zero-knowledge, since Fibonacci values are publicly computable. Succinct verification aims to reduce the cost of verification relative to the underlying computation.

> **Note:** This example is not succinct in practice. Further documentation on succinctness is pending.

The circuit takes two public inputs, representing $\mathrm{fib}(0)$ and $\mathrm{fib}(1)$, and returns $\mathrm{fib}(1000)$ as its public output.

```rust
fn circuit<V: Val, C: ConstraintSystem<F, V>>(
    cs: &mut C,
    public_input: [Var<V>; 2],
) -> ([Var<V>; 1], [Var<V>; 0]) {
    let [_, res] = (0..N).fold(public_input, |last_two, _| {
        let [a, b] = last_two;
        let c = cs.add(a, b.clone());
        [b, c]
    });

    ([res], [])
}
```

This example more closely reflects the actual implementation, which can be found in [example2.rs](./lilium/examples/example2.rs).

#### Example 3 – Confidential bank balance verification – Implementation

This example makes use of circuit types, of which `Uint` is currently the only available implementation. Circuit types simplify the implementation of functionality that would otherwise require many variables and gates.

`Uint::new`, for example, creates approximately 32 variables and 96 constraints. `Uint::new(cs, x)` creates a new variable with the same value as `x`, but constrained to fit within an N-bit unsigned integer – the interval $[0, 2^{32})$ in this case.

Since the value remains unchanged, the returned variable can be discarded, as indicated by `_int`. The original variable is now constrained to the range of a `u32`.

To demonstrate that the balance is at least USD 30, the minimum amount is subtracted from the original balance, and a second range check ensures that the difference is non-negative.

```rust
fn circuit<V: Val, C: ConstraintSystem<F, V>>(
    cs: &mut C,
    public_input: [Var<V>; 1],
) -> ([Var<V>; 0], [Var<V>; 1]) {
    let [minimum] = public_input;

    let amount = cs.free_variable(|_, _| balance());
    let _int: Uint<V, 32> = Uint::new(cs, amount.clone());

    let amount_less_minimum = cs.sub(amount.clone(), minimum);
    let _int: Uint<V, 32> = Uint::new(cs, amount_less_minimum);

    ([], [amount])
}

```

The output returned at the end of the circuit is not a public output, as this circuit has none. It is instead a private output, which is similar in structure but contains information available only to the prover after proof generation and is not disclosed to the verifier.

## Features

### Custom gates

A gate is defined by a type implementing the [`Gate`](./ccs/src/constraint_system.rs) trait:

```rust
pub trait Gate<const IO: usize, const I: usize, const O: usize> {
    fn gate<V: Val>(i: [V; I]) -> [V; O];
    fn check<V: Val>(i: [V; I], o: [V; O]) -> Constraints<V>;
}
```

The `gate` method maps inputs to outputs, while `check` defines the constraints relating them. A constraint is an equation that evaluates to zero when satisfied.

Gates are currently defined independently of any particular field and support arbitrary degree, input and output arity, and one or more constraints.

> **Note:** Folding currently requires every gate in the circuit to have a single constraint.

The circuit builder API supports arbitrary numbers and types of gates. A `CircuitKey` can be generated for any circuit given an appropriate configuration.

The following examples illustrate the interface. See [ccs/src/gates.rs](./ccs/src/gates.rs) for additional implementations.

```rust
pub enum Equality {}

impl Gate<2, 2, 0> for Equality {
    fn gate<V: Val>(_i: [V; 2]) -> [V; 0] {
        []
    }

    fn check<V: Val>(i: [V; 2], _o: [V; 0]) -> Constraints<V> {
        let [a, b] = i;
        Constraints::from(a - b)
    }
}

pub enum Square {}

impl Gate<2, 1, 1> for Square {
    fn gate<V: Val>(i: [V; 1]) -> [V; 1] {
        let [x] = i;
        [x.clone() * x]
    }

    fn check<V: Val>(i: [V; 1], o: [V; 1]) -> Constraints<V> {
        let ([x], [expected]) = (i, o);
        let xx = x.clone() * x;
        Constraints::from(xx - expected)
    }
}
```

`IO` is the sum of `I` and `O`. `Constraints` represents a list of expressions that must evaluate to zero. For single-constraint gates, the `From<V>` implementation provides a convenient constructor, as illustrated above.

### Circuit-level gates

Some proof systems, including those based on R1CS and certain PLONK implementations, provide a single generic gate supporting arithmetic operations. A circuit consists of multiple instances of that gate.

Other systems provide implementation-level custom gates: a predefined selection of specialized gates that may outperform generic gates for particular applications. Many PLONK implementations follow this approach.

A limitation of implementation-level custom gates is that library users can only choose from the available gates. Adding a new gate requires modifying the implementation of the library itself. From the user's perspective, these gates therefore offer limited customizability.

Going a step further, a proof system can expose an interface that allows users to define and use their own gates.

A limitation common to all the approaches described so far is that they define gates at the proof-system level. This means that gates, whether fixed or custom, are defined within the proof system and subsequently used by the circuit.

While this is not a major limitation, further flexibility can be achieved through circuit-level custom gates. These allow users to include any desired gate in a circuit, with the proof system automatically inferring the required gates directly from the circuit, without any additional configuration.

This approach improves ease of use and facilitates other features, such as circuit composition, since the set of gates used by the composition of two circuits is simply the union of the gates used by each of them.

The extent to which a gate can be customized also varies across proof systems. There are three main aspects to consider:

- **Degree:** While addition can usually be performed as many times as needed, multiplication increases the degree of the gate. Some implementations may impose a maximum degree; for example, a square gate may be supported while a cube gate is not. Even when higher degrees are supported, prover performance may be affected to a greater extent in some implementations than in others.
- **Arity:** The number of inputs and outputs a gate can have may be fixed or flexible. A common option is $N \to 1$ gates, which allow any number of inputs but only one output.
- **Number of constraints:** A useful gate has one or more constraints. Most gates have one, while some advanced gates have several. A constraint is an equation that must hold between the inputs and outputs. For example, $a + b = c$ is the constraint for an addition gate. For most $N \to 1$ gates, a single constraint is sufficient, whereas $N \to M$ gates are likely to require several.

Lileum supports circuit-level custom gates of arbitrary degree and arity, with any number of constraints. Folding currently supports single-constraint gates only. Prover cost scales linearly with degree; counting from degree zero, a degree-three gate takes twice the prover time of a degree-one gate.

### Circuit composition

Since the core of a circuit is simply a function, one circuit can be called from within another. For example, consider the following Poseidon2 permutation circuit:

```rust
pub struct TestingHash;

impl<F: Field> Circuit<F, 3, 3, 3> for TestingHash {
    type PrivateInput = ();

    type PrivateOutput = [F; 3];

    fn circuit<V: Val, C: ConstraintSystem<F, V>>(
        cs: &mut C,
        public_input: [Var<V>; 3],
    ) -> ([Var<V>; 3], [Var<V>; 3]) {
        ...
    }

    fn handle_output(out: [F; 3]) -> Self::PrivateOutput {
        out
    }
}
```

This circuit can then be called several times to create a hash-chain circuit:

```rust
pub struct HashChain<const N: usize>;

impl<F: Field, const N: usize> Circuit<F, 1, 1, 1> for HashChain<N> {
    type PrivateInput = ();

    type PrivateOutput = F;

    fn circuit<V: Val, C: ConstraintSystem<F, V>>(
        cs: &mut C,
        public_input: [Var<V>; 1],
    ) -> ([Var<V>; 1], [Var<V>; 1]) {
        let [x] = public_input;
        let mut state = [(); 3].map(|_| x.clone());

        for _ in 0..N {
            //HERE
            let (new_state, _) = TestingHash::circuit(cs, state);
            state = new_state;
        }

        let [out, _, _] = state;
        ([out.clone()], [out])
    }

    fn handle_output([out]: [F; 1]) -> Self::PrivateOutput {
        out
    }
}
```

### Folding

Folding allows two instances to be merged into a single instance, such that the new instance is valid only if both original instances were valid.

The process can be repeated to fold N instances into one. However, even if every folding operation is successful, the validity of the original instances is not established until the folded instance is proved.

```rust
let key = CircuitKey::<Fr, Sponge, MyCircuit, Scheme>::new();

let (instance1, witness1, _) = key.commit_witness([input1]);
let (instance2, witness2, _) = key.commit_witness([input2]);

let instances = (instance1, instance2);
let witnesses = [witness1, witness2];

// Prover fold both instance-witness pairs, getting a new
// instance-witness pair, and a folding proof.
let (prover_instance, witness, fold_proof) = key.fold(instances, witnesses);

// Verifier does the same, but without witnesses, receives only an instance.
let verifier_instance = key.fold_instances(instances, fold_proof);
// The same instance as the prover.
assert_eq!(prover_instance, verifier_instance);
```

#### Applications of folding

Folding has three main applications:

- **Smaller circuits:** If a circuit can be divided into smaller chunks, each chunk still needs to be folded, but only a single small folded instance needs to be proved at the end. For the same circuit size, folding performs considerably better than full proving.
- **Unbounded or variable computations:** If a computation can be defined as an arbitrary number of smaller steps, only as many steps as are required in each particular instance need to be proved. Without folding, a large circuit would have to be defined for the worst-case scenario.
- **Reduced verification time:** Verification of Lileum proofs takes $O(\log n)$ plus `pcs.open`. This means that if the commitment scheme has $O(n)$ verification time, verification can take several seconds and is not succinct. Folding, on the other hand, has $O(1)$ verification time with respect to circuit size, regardless of the commitment scheme used.

## Benchmarks

Benchmarks are located in `lilium/benches/runtime`.

Run the benchmarks:

```bash
cargo bench --bench runtime
```

The report is written to `target/criterion`.

Results are presented below for single-threaded and multi-threaded execution.

The values reported in the charts represent witness lengths (the number of variables, including public inputs and outputs). For the HashChain circuit, the witness length equals the number of constraints plus one.

### Single-threaded

All benchmarks are based on the [HashChain](https://github.com/LileumLabs/lileum/blob/threading/lilium/src/testing/utils.rs#L87) circuit, which computes a Poseidon2 chain of a specified length.

The lengths are chosen so that the number of constraints is just below the next power of two. The reports show witness lengths, rather than chain lengths. The measured chain lengths and corresponding constraint counts are summarized below.

| Benchmark configuration | Value |
|---|---|
| Environment | Azure Standard FX2mds VM |
| Execution | Single-threaded |
| Chain lengths | `11, 22, 44, 89, 178, 356, 712, 1424, 2849, 5698` |
| Constraint counts | $2^{12}$ to $2^{21}$ |

The single-threaded benchmark data available in `data/benchmarks/single_threaded` covers the following ranges:

| Benchmark | Chain lengths | Constraint counts |
|---|---|---|
| Proving time | `11` to `178` | $2^{12}$ to $2^{16}$ |
| Folding time | `11` to `5698` | $2^{12}$ to $2^{21}$ |
| Commit and fold | `11` to `5698` | $2^{12}$ to $2^{21}$ |

#### Proving time

![Proving time benchmark](https://github.com/LileumLabs/lileum/blob/master/data/benchmarks/single_threaded/Proving%20Time/report/lines.svg)

#### Folding time

![Folding time benchmark](https://github.com/LileumLabs/lileum/blob/master/data/benchmarks/single_threaded/Folding%20Time/report/lines.svg)

#### Commit and fold

In practice, two standalone instances are rarely available for folding. More commonly, a running instance is maintained and a new instance is created to be folded into it. This benchmark measures the time required to commit to an instance in addition to the folding time, providing a more realistic comparison with proving.

![Commit and fold benchmark](https://github.com/LileumLabs/lileum/blob/master/data/benchmarks/single_threaded/Commit%20and%20fold/report/lines.svg)

### Multi-threaded

The current multi-threaded implementation represents an initial approach to parallelization, with further opportunities for optimization. The initial implementation was developed within a single day to make use of available Azure credits, yielding promising preliminary results.

| Benchmark configuration | Value |
|---|---|
| Environment | Azure Standard FX48mds VM |
| Execution | Multi-threaded |

The multi-threaded benchmark data available in `data/benchmarks/multi_threaded` covers the following ranges:

| Benchmark | Chain lengths | Constraint counts |
|---|---|---|
| Proving time | `11` to `712` | $2^{12}$ to $2^{18}$ |
| Folding time | `11` to `5698` | $2^{12}$ to $2^{21}$ |
| Commit and fold | `11` to `5698` | $2^{12}$ to $2^{21}$ |

#### Proving time

![Proving time benchmark](https://github.com/LileumLabs/lileum/blob/threading/data/benchmarks/multi_threaded/Proving%20Time/report/lines.svg)

#### Folding time

![Folding time benchmark](https://github.com/LileumLabs/lileum/blob/threading/data/benchmarks/multi_threaded/Folding%20Time/report/lines.svg)

#### Commit and fold

In practice, two standalone instances are rarely available for folding. More commonly, a running instance is maintained and a new instance is created to be folded into it. This benchmark measures the time required to commit to an instance in addition to the folding time, providing a more realistic comparison with proving.

![Commit and fold benchmark](https://github.com/LileumLabs/lileum/blob/threading/data/benchmarks/multi_threaded/Commit%20and%20fold/report/lines.svg)

## Design considerations

This section describes the library’s internal design considerations. It goes beyond what is necessary to use the library and can be skipped by readers interested only in its use.

### History

The project began as a straightforward implementation of HyperNova, aiming to implement an argument of knowledge for the relation and the folding scheme defined in the paper. Over time, its scope expanded towards a more useful and powerful library, departing from HyperNova and CCS.

The main design goal in moving away from CCS was to make the arithmetization the direct target of circuits, without requiring compatibility with R1CS, PLONK, or AIR.

- Matrices are used as in CCS, but with additional restrictions that make them isomorphic to one-hot encodings.
- Explicit selectors are represented as plain polynomials rather than additional matrices.
- Public inputs are handled differently to simplify and optimize the implementation.
- Further changes are planned to improve support for constants and introduce lookups.

HyperNova’s folding scheme was never implemented, as the NeutronNova approach emerged and was preferred. The latter is the approach currently implemented. NeutronNova’s folding scheme is not expected to work with the sparse polynomials required for lookups. Supporting lookups will therefore likely involve using all three approaches: Nova, HyperNova, and NeutronNova.

### Dependencies

Lileum relies on a minimal set of external dependencies: `ark-ff`, and `ark-ec` when using the default IPA-based polynomial commitment scheme.

The internal crates are described below.

#### Ccs

Implements circuit-related functionality:

- The `Circuit` interface.
- Constraint generation from circuits.
- Witness generation.
- A structure representing circuits.
- Common gate implementations.

Some identifiers are yet to be renamed from CCS to LCS.

#### Commit

Defines traits representing folding schemes, as well as utilities for committing to and opening multiple polynomials and for batching. It also includes an implementation of an IPA-based polynomial commitment scheme, used as the default commitment scheme when needed.

#### Hash-to-curve

This crate is a dependency of the IPA commitment scheme. It was originally developed as a separate crate in anticipation of additional functionality needed to support folding. For now, further development is not expected to be necessary until work on public recursion begins.

#### Spark

A partial implementation of the Spark sparse polynomial commitment scheme, which allows commitments to large polynomials containing many zeros at a cost determined only by their non-zero elements.

It implements a variant referred to as *static Spark*, in which the commitment is assumed to be well formed and fewer checks are therefore required. This works for commitments to matrices in circuit keys, but would not work for lookups, for example.

Depending on how lookups are implemented in the future, the implementation may be extended to full Spark, allowing opening proofs for untrusted commitments.

#### Sponge

Implements a generic sponge/duplex, compatible with any permutation, a trait defining permutations, and a generic implementation of the Poseidon2 permutation. The Poseidon2 permutation is expected to work with any field, although a few cases are not yet handled. The current implementation is sufficient for most prime fields of 256 bits or more.

#### Sumcheck

Currently the most complex crate, it implements a generic and efficient sumcheck prover and verifier, along with several utilities required by them. It also includes a sumfold implementation and specialized zerocheck provers.

#### Transcript

Implements the Fiat–Shamir transcript and defines `Protocol` and `Reduction`, representing an argument of knowledge and a reduction of knowledge, respectively. The implementation predates familiarity with reductions of knowledge and therefore does not strictly match the formal definition. Their main purpose is to support structured and composable definitions of protocols while guarding against many common bugs that compromise soundness.

`Protocol` has seen little use, and even in the few cases where it is used, it is not used fully. Future development will likely remove `Protocol` and retain only `Reduction`, bringing it closer to the formal definition.

## Q&A

This section addresses additional topics not covered in the preceding sections.

### Are small fields supported (less than 128 bits)?

With a suitable commitment scheme, everything is expected to run as intended over smaller fields. However, the security level would be insufficient, since the security of sumcheck depends on the size of its challenges.

Supporting smaller fields securely would require updating sumcheck to use an extension field of sufficient size.

### What are the requirements for stabilization (version 1.0)?

The current requirements for version 1.0 are:

- Address all outstanding TODOs.
- Document the public interfaces of all crates.
- Improve proving performance, primarily through a redesign of Spark.
- Complete planned refactoring work.

### Is parallel execution supported?

Parallel execution is partially supported in this branch. The `commit` and `sumcheck` crates use Rayon to parallelize selected operations in the IPA commitment scheme and in the sumcheck and folding provers; the other crates do not use Rayon directly. The current implementation is an initial approach to parallelization, with further opportunities for optimization; see [Multi-threaded](#multi-threaded). In the future, the aim is to develop a clean design that generalizes to hardware acceleration.

### Is Wasm or `no_std` supported?

The codebase currently uses `std`, as avoiding it has not been a concern so far. However, it is not required anywhere, and a simple refactoring should allow all crates to support `no_std`.

## References

For research papers and related technical literature, see the [Research section](https://lileum.io/#research) of the Lileum Developer Portal.

## Licensing

Lileum is developed and maintained by **Lileum Labs Ltd**.

Copyright © 2026 Lileum Labs Ltd.

### Open-source licensing

The software and associated documentation in this repository are made
available under your choice of:

- the [Apache License, Version 2.0](LICENSE-APACHE); or
- the [MIT License](LICENSE-MIT).

You may use, reproduce, modify and distribute the software in accordance
with the terms of either license, at your option.

The full license terms are set out in
[`LICENSE-APACHE`](LICENSE-APACHE) and [`LICENSE-MIT`](LICENSE-MIT).

### Commercial licensing and enterprise support

Lileum Labs Ltd offers commercial licensing and professional services for
organizations requiring enterprise-grade terms, technical support, custom
integrations, service-level commitments and warranties.

For commercial licensing, enterprise integrations and technology
partnerships, please contact [contact@lileum-labs.com](mailto:contact@lileum-labs.com).
