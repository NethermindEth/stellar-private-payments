use std::{env, fs, path::Path, process::Command};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(circom_prime, values(\"bn128\", \"bls12381\"))");
    if cfg!(feature = "build-witness") {
        let prime = env::var("CIRCOM_PRIME").unwrap_or_else(|_| "bn128".to_owned());
        println!("cargo::rustc-cfg=circom_prime=\"{prime}\"");

        let witness_cpp = env::var("WITNESS_CPP").unwrap();
        let library_path = env::var("CIRCOM_LIBRARY_PATH");
        let circuit_file = Path::new(&witness_cpp);
        let circuit_name = circuit_file.file_stem().unwrap().to_str().unwrap();

        let mut cmd = Command::new("circom");
        cmd.arg(fs::canonicalize(circuit_file).unwrap())
            .arg("--c")
            .arg("--O2")
            .arg("--prime")
            .arg(&prime);
        if let Ok(library_path) = library_path {
            cmd.arg("-l").arg(fs::canonicalize(library_path).unwrap());
        }
        let status = cmd.status().unwrap();
        assert!(status.success());

        let cpp = Path::new("./")
            .join(circuit_name.to_owned() + "_cpp")
            .join(circuit_name.to_owned() + ".cpp");

        println!("cargo:warning=\"{}\"", cpp.to_str().unwrap());

        let status = Command::new("./script/replace.sh")
            .arg(cpp.to_str().unwrap())
            .status()
            .unwrap();
        assert!(status.success());

        cxx_build::bridge("src/generate.rs")
            .file("src/circuit.cc")
            .flag_if_supported("-std=c++14")
            .flag_if_supported("-w")
            .flag_if_supported("-d")
            .flag_if_supported("-g")
            .compile("circom-witness-rs");

        println!("cargo:rerun-if-env-changed=CIRCOM_PRIME");
        println!("cargo:rerun-if-changed=src/main.rs");
        println!("cargo:rerun-if-changed=src/circuit.cc");
        println!("cargo:rerun-if-changed=include/circuit.h");
    }
}
