use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};

#[test]
fn probe_rip_relative() {
    // lea rdx,[rip+0x23ad3] at 0x140001f06 (from lzfse.exe usage())
    let bytes = [0x48u8, 0x8d, 0x15, 0xd3, 0x3a, 0x02, 0x00];
    let ip = 0x140001f06u64;
    let mut d = Decoder::with_ip(64, &bytes, ip, DecoderOptions::NONE);
    let ins = d.decode();
    println!("mnemonic={:?} len={} base={:?} disp={:#x} target={:#x}",
        ins.mnemonic(), ins.len(), ins.memory_base(),
        ins.memory_displacement64(),
        ip + ins.len() as u64 + ins.memory_displacement64());
    assert_eq!(ins.memory_base(), Register::RIP);

    // mov rax,[rip+0x3382a] at 0x1400017cf (security cookie)
    let bytes2 = [0x48u8, 0x8b, 0x05, 0x2a, 0x38, 0x03, 0x00];
    let ip2 = 0x1400017cfu64;
    let mut d2 = Decoder::with_ip(64, &bytes2, ip2, DecoderOptions::NONE);
    let ins2 = d2.decode();
    println!("mov: base={:?} target={:#x}", ins2.memory_base(),
        ip2 + ins2.len() as u64 + ins2.memory_displacement64());
    assert_eq!(ins2.mnemonic(), Mnemonic::Mov);
    assert_eq!(ins2.memory_base(), Register::RIP);
}
