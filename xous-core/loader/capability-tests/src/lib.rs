#[path = "../../src/capability.rs"]
mod capability;

#[path = "../../src/env.rs"]
mod env;

mod xous_arguments {
    pub type XousArgumentCode = u32;
    pub type XousSize = u32;

    pub trait XousArgument: std::fmt::Display {
        fn code(&self) -> XousArgumentCode;
        fn length(&self) -> XousSize;
        fn serialize(&self, output: &mut dyn std::io::Write) -> std::io::Result<usize>;
    }
}

#[path = "../../../tools/src/tags/pidn.rs"]
mod pidn;

#[cfg(test)]
mod conformance;
