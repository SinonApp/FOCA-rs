//! Projection-profile deskew for scanned pages.
//!
//! Dark pixels of a half-size copy are projected onto the vertical axis for every candidate
//! angle in +-5 degrees; the angle with the sharpest row profile (largest variance) is the one
//! that makes text lines horizontal. Pages are rotated only when the angle exceeds
//! [`MIN_ROTATE_DEG`]: tiny corrections cost interpolation blur and gave nothing in measurements.

use crate::Gray;

/// Search range in degrees (both directions).
pub const MAX_SKEW_DEG: f32 = 5.0;
/// Angles below this are left alone.
pub const MIN_ROTATE_DEG: f32 = 0.3;
const COARSE_STEP: f32 = 0.25;
const FINE_STEP: f32 = 0.05;

/// Otsu threshold of an 8-bit histogram.
fn otsu(hist: &[u64; 256]) -> u8 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 128;
    }
    let sum_all: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, &c)| i as f64 * c as f64)
        .sum();
    let (mut w_b, mut sum_b, mut best, mut thr) = (0f64, 0f64, -1f64, 128u8);
    for (t, &c) in hist.iter().enumerate() {
        w_b += c as f64;
        if w_b == 0.0 {
            continue;
        }
        let w_f = total as f64 - w_b;
        if w_f == 0.0 {
            break;
        }
        sum_b += t as f64 * c as f64;
        let (m_b, m_f) = (sum_b / w_b, (sum_all - sum_b) / w_f);
        let between = w_b * w_f * (m_b - m_f) * (m_b - m_f);
        if between > best {
            best = between;
            thr = t as u8;
        }
    }
    thr
}

/// Coordinates (relative to the centre) of dark pixels on a 2x subsampled grid.
fn dark_points(img: &Gray) -> (Vec<(f32, f32)>, f32) {
    let mut hist = [0u64; 256];
    for &p in &img.data {
        hist[p as usize] += 1;
    }
    let thr = otsu(&hist);
    let (cx, cy) = (img.width as f32 / 2.0, img.height as f32 / 2.0);
    let expected = (img.width as usize).saturating_mul(img.height as usize);
    if img.width == 0 || img.height == 0 || img.data.len() < expected {
        return (Vec::new(), 1.0);
    }
    let mut pts = Vec::new();
    for y in (0..img.height).step_by(2) {
        let start = (y as usize).saturating_mul(img.width as usize);
        let end = start.saturating_add(img.width as usize);
        let Some(row) = img.data.get(start..end) else {
            break;
        };
        for x in (0..img.width).step_by(2) {
            if row[x as usize] <= thr {
                pts.push((x as f32 - cx, y as f32 - cy));
            }
        }
    }
    let diag = ((img.width as f32).hypot(img.height as f32) / 2.0).ceil();
    (pts, diag)
}

/// Variance of the row histogram after rotating the points by `deg`.
fn profile_score(pts: &[(f32, f32)], diag: f32, deg: f32, bins: &mut Vec<u32>) -> f64 {
    let (s, c) = deg.to_radians().sin_cos();
    let n = (2.0 * diag) as usize / 2 + 2;
    bins.clear();
    bins.resize(n, 0);
    for &(x, y) in pts {
        let yr = x * s + y * c + diag;
        let b = (yr / 2.0) as usize;
        if let Some(v) = bins.get_mut(b) {
            *v += 1;
        }
    }
    let mean = pts.len() as f64 / n as f64;
    bins.iter()
        .map(|&v| (v as f64 - mean) * (v as f64 - mean))
        .sum::<f64>()
        / n as f64
}

/// Estimated rotation (degrees) that makes the text lines of `img` horizontal; pass it to
/// [`rotate`]. Returns 0 for pages with too little ink to judge.
pub fn estimate(img: &Gray) -> f32 {
    let (pts, diag) = dark_points(img);
    let area = (img.width as usize * img.height as usize / 4).max(1);
    // Blank pages and pages that are almost fully dark (photos) have no line structure.
    if pts.len() < 200 || pts.len() > area * 6 / 10 {
        return 0.0;
    }
    let mut bins = Vec::new();
    let mut search = |from: f32, to: f32, step: f32| {
        let (mut best, mut best_a) = (f64::MIN, 0.0f32);
        let steps = ((to - from) / step).round() as i32;
        for i in 0..=steps {
            let a = from + i as f32 * step;
            let sc = profile_score(&pts, diag, a, &mut bins);
            if sc > best {
                best = sc;
                best_a = a;
            }
        }
        best_a
    };
    let coarse = search(-MAX_SKEW_DEG, MAX_SKEW_DEG, COARSE_STEP);
    search(coarse - COARSE_STEP, coarse + COARSE_STEP, FINE_STEP)
}

/// Rotates `img` by `deg` around its centre (bilinear, white border, same size).
pub fn rotate(img: &Gray, deg: f32) -> Gray {
    let (s, c) = deg.to_radians().sin_cos();
    let (w, h) = (img.width as usize, img.height as usize);
    let (cx, cy) = (w as f32 / 2.0, h as f32 / 2.0);
    let mut out = vec![255u8; w * h];
    let px = |x: isize, y: isize| -> f32 {
        if x < 0 || y < 0 || x as usize >= w || y as usize >= h {
            255.0
        } else {
            img.data[y as usize * w + x as usize] as f32
        }
    };
    for oy in 0..h {
        let dy = oy as f32 + 0.5 - cy;
        for ox in 0..w {
            let dx = ox as f32 + 0.5 - cx;
            // inverse of the forward rotation used by `profile_score`
            let sx = c * dx + s * dy + cx - 0.5;
            let sy = -s * dx + c * dy + cy - 0.5;
            let (x0, y0) = (sx.floor(), sy.floor());
            let (fx, fy) = (sx - x0, sy - y0);
            let (x0, y0) = (x0 as isize, y0 as isize);
            let top = px(x0, y0) * (1.0 - fx) + px(x0 + 1, y0) * fx;
            let bot = px(x0, y0 + 1) * (1.0 - fx) + px(x0 + 1, y0 + 1) * fx;
            out[oy * w + ox] = (top * (1.0 - fy) + bot * fy).round().clamp(0.0, 255.0) as u8;
        }
    }
    Gray {
        width: img.width,
        height: img.height,
        data: out,
    }
}

/// Deskews a page when its estimated skew is large enough; returns the applied angle.
pub fn deskew(img: Gray) -> (Gray, f32) {
    let a = estimate(&img);
    if a.abs() < MIN_ROTATE_DEG {
        return (img, 0.0);
    }
    (rotate(&img, a), a)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// White page with horizontal black "text lines" of short dashes.
    fn lined_page() -> Gray {
        let (w, h) = (800u32, 600u32);
        let mut data = vec![255u8; (w * h) as usize];
        for line in 0..14u32 {
            let y0 = 60 + line * 36;
            for y in y0..y0 + 12 {
                for x in 80..720u32 {
                    if (x / 9) % 4 != 3 {
                        data[(y * w + x) as usize] = 0;
                    }
                }
            }
        }
        Gray {
            width: w,
            height: h,
            data,
        }
    }

    #[test]
    fn straight_page_is_left_alone() {
        let page = lined_page();
        assert!(estimate(&page).abs() < 0.1);
        let (out, a) = deskew(page.clone());
        assert_eq!(a, 0.0);
        assert_eq!(out, page);
    }

    #[test]
    fn skewed_page_is_straightened() {
        for skew in [2.0f32, -3.5, 1.0] {
            let tilted = rotate(&lined_page(), skew);
            let a = estimate(&tilted);
            assert!((a + skew).abs() <= 0.15, "skew {skew}: estimate {a}");
            let (fixed, applied) = deskew(tilted);
            assert!((applied + skew).abs() <= 0.15);
            assert!(estimate(&fixed).abs() <= 0.15);
        }
    }

    #[test]
    fn blank_and_dark_pages_report_zero() {
        let blank = Gray {
            width: 300,
            height: 300,
            data: vec![255; 90_000],
        };
        assert_eq!(estimate(&blank), 0.0);
        let dark = Gray {
            width: 300,
            height: 300,
            data: vec![0; 90_000],
        };
        assert_eq!(estimate(&dark), 0.0);
    }

    #[test]
    fn otsu_splits_two_peaks() {
        let mut h = [0u64; 256];
        h[20] = 100;
        h[230] = 900;
        let t = otsu(&h);
        assert!((20..230).contains(&t));
    }
}
