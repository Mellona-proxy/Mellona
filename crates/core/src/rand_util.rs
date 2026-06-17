pub fn rand_byte() -> u8 {
    let mut buf = [0u8; 1];
    openssl::rand::rand_bytes(&mut buf).expect("openssl rand 失败");
    buf[0]
}

pub fn generate_random_string(len: usize) -> String {
    let chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let chars_len = chars.len() as u8;
    // 使用拒绝采样消除模偏差
    let threshold = (u8::MAX - chars_len + 1) % chars_len; // = 256 % 62 = 6
    (0..len)
        .map(|_| {
            loop {
                let byte = rand_byte();
                if byte >= threshold {
                    let idx = (byte - threshold) as usize % chars.len();
                    break chars.chars().nth(idx).unwrap();
                }
            }
        })
        .collect()
}
