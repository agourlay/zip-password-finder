use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use zip_password_finder::charsets::charset_lowercase_letters;
use zip_password_finder::password_gen::PasswordGenerator;
use zip_password_finder::progress::Progress;

pub fn criterion_benchmark(c: &mut Criterion) {
    c.bench_function("generate_password", |b| {
        let charset = charset_lowercase_letters();
        let min_password_len = 3;
        let max_password_len = 5;
        b.iter(|| {
            let iterator = PasswordGenerator::new(
                &charset,
                min_password_len,
                max_password_len,
                None,
                0,
                1,
                Progress::hidden(),
            );
            let _last = black_box(iterator.last());
        });
    });
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
