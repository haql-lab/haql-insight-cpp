#include "haql_insight/math_util.h"
#include <cmath>
#include <algorithm>
#include <numeric>
#include <stdexcept>

namespace haql_insight {

// ---------------------------------------------------------------------------
// Regularized incomplete beta function  I_x(a,b)
// Continued-fraction / Lentz's method
// ---------------------------------------------------------------------------
static double reg_inc_beta(double x, double a, double b) {
    if (x < 0.0 || x > 1.0) return 0.0;
    if (x == 0.0 || x == 1.0) return x;

    // Use reflection I_x(a,b) = 1 - I_{1-x}(b,a) for stability
    if (x > (a + 1.0) / (a + b + 2.0))
        return 1.0 - reg_inc_beta(1.0 - x, b, a);

    double lbeta = std::lgamma(a) + std::lgamma(b) - std::lgamma(a + b);
    double front = std::exp(std::log(x) * a + std::log1p(-x) * b - lbeta - std::log(a));

    // Modified Lentz's method
    double f = 1.0, C = 1.0, D = 1.0 - (a + b) * x / (a + 1.0);
    if (std::abs(D) < 1e-30) D = 1e-30;
    D = 1.0 / D;
    C = 1.0;
    f = D;

    const int max_iter = 300;
    for (int m = 1; m <= max_iter; ++m) {
        int m2 = 2 * m;

        // Even step
        double alpha = static_cast<double>(m) * (b - static_cast<double>(m)) * x /
                       ((a + static_cast<double>(m2) - 1.0) * (a + static_cast<double>(m2)));
        D = 1.0 + alpha * D;
        if (std::abs(D) < 1e-30) D = 1e-30;
        C = 1.0 + alpha / C;
        if (std::abs(C) < 1e-30) C = 1e-30;
        D = 1.0 / D;
        f *= D * C;

        // Odd step
        alpha = -(a + static_cast<double>(m)) * (a + b + static_cast<double>(m)) * x /
                ((a + static_cast<double>(m2)) * (a + static_cast<double>(m2) + 1.0));
        D = 1.0 + alpha * D;
        if (std::abs(D) < 1e-30) D = 1e-30;
        C = 1.0 + alpha / C;
        if (std::abs(C) < 1e-30) C = 1e-30;
        D = 1.0 / D;
        double delta = D * C;
        f *= delta;

        if (std::abs(delta - 1.0) < 1e-12)
            break;
    }

    return front * f;
}

// ===========================================================================
// Descriptive statistics
// ===========================================================================

double MathUtil::mean(const std::vector<double>& v) {
    if (v.empty()) return 0.0;
    return std::accumulate(v.begin(), v.end(), 0.0) / static_cast<double>(v.size());
}

double MathUtil::stddev(const std::vector<double>& v) {
    if (v.size() < 2) return 0.0;
    double m = mean(v);
    double sq = 0.0;
    for (double x : v) {
        double d = x - m;
        sq += d * d;
    }
    return std::sqrt(sq / static_cast<double>(v.size() - 1));
}

double MathUtil::min(const std::vector<double>& v) {
    if (v.empty()) return 0.0;
    return *std::min_element(v.begin(), v.end());
}

double MathUtil::max(const std::vector<double>& v) {
    if (v.empty()) return 0.0;
    return *std::max_element(v.begin(), v.end());
}

double MathUtil::percentile(const std::vector<double>& v, double p) {
    if (v.empty()) return 0.0;
    std::vector<double> s = v;
    std::sort(s.begin(), s.end());
    double rank = (p / 100.0) * static_cast<double>(s.size() - 1);
    size_t lo = static_cast<size_t>(rank);
    size_t hi = std::min(lo + 1, s.size() - 1);
    double w = rank - static_cast<double>(lo);
    return s[lo] * (1.0 - w) + s[hi] * w;
}

double MathUtil::skewness(const std::vector<double>& v) {
    if (v.size() < 3) return 0.0;
    double m = mean(v);
    double s = stddev(v);
    if (s == 0.0) return 0.0;
    double n = static_cast<double>(v.size());
    double sum = 0.0;
    for (double x : v) {
        double d = (x - m) / s;
        sum += d * d * d;
    }
    return sum / n;
}

double MathUtil::kurtosis(const std::vector<double>& v) {
    if (v.size() < 4) return 0.0;
    double m = mean(v);
    double s = stddev(v);
    if (s == 0.0) return 0.0;
    double n = static_cast<double>(v.size());
    double sum = 0.0;
    for (double x : v) {
        double d = (x - m) / s;
        double d2 = d * d;
        sum += d2 * d2;
    }
    return sum / n - 3.0;
}

// ===========================================================================
// Regression / polynomial helpers
// ===========================================================================

LinRegResult MathUtil::linear_regression(const std::vector<double>& x,
                                         const std::vector<double>& y) {
    LinRegResult res;
    if (x.size() != y.size() || x.size() < 2) return res;

    size_t n = x.size();
    double mx = mean(x);
    double my = mean(y);

    double sxx = 0.0, sxy = 0.0, syy = 0.0;
    for (size_t i = 0; i < n; ++i) {
        double dx = x[i] - mx;
        double dy = y[i] - my;
        sxx += dx * dx;
        sxy += dx * dy;
        syy += dy * dy;
    }

    if (sxx == 0.0) return res;

    res.slope     = sxy / sxx;
    res.intercept = my - res.slope * mx;

    // R²
    double ss_res = 0.0, ss_tot = 0.0;
    for (size_t i = 0; i < n; ++i) {
        double fit = res.slope * x[i] + res.intercept;
        ss_res += (y[i] - fit) * (y[i] - fit);
        ss_tot += (y[i] - my) * (y[i] - my);
    }
    res.r_squared = (ss_tot > 0.0) ? 1.0 - ss_res / ss_tot : 0.0;

    // Standard error of the slope
    if (n > 2) {
        double mse = ss_res / static_cast<double>(n - 2);
        res.std_err = std::sqrt(mse / sxx);

        // p-value (two-tailed t-test)
        double t = std::abs(res.slope / res.std_err);
        int df = static_cast<int>(n) - 2;
        // CDF of |t|:  p = I_{df/(df+t²)}(df/2, 0.5)
        double x_beta = static_cast<double>(df) / (static_cast<double>(df) + t * t);
        res.p_value = reg_inc_beta(x_beta, static_cast<double>(df) * 0.5, 0.5);
    }

    return res;
}

std::vector<double> MathUtil::polyfit(const std::vector<double>& x,
                                      const std::vector<double>& y,
                                      int degree) {
    if (x.empty() || x.size() != y.size() || degree < 1)
        return {};

    // degree == 1 → delegate to linear_regression
    if (degree == 1) {
        auto lr = linear_regression(x, y);
        return {lr.intercept, lr.slope};
    }

    // degree > 1 → normal equations on Vandermonde matrix
    size_t n = x.size();
    int m = degree + 1;   // number of coefficients

    // Build A = XᵀX  (size m×m)  and  b = Xᵀy  (size m)
    std::vector<std::vector<double>> A(static_cast<size_t>(m),
                                       std::vector<double>(static_cast<size_t>(m), 0.0));
    std::vector<double> b(static_cast<size_t>(m), 0.0);

    for (size_t i = 0; i < n; ++i) {
        double xi  = x[i];
        double yi  = y[i];
        double xj  = 1.0;   // xi^j
        for (int j = 0; j < m; ++j) {
            double xk = 1.0;   // xi^k
            for (int k = 0; k < m; ++k) {
                A[static_cast<size_t>(j)][static_cast<size_t>(k)] += xj * xk;
                xk *= xi;
            }
            b[static_cast<size_t>(j)] += xj * yi;
            xj *= xi;
        }
    }

    // Gaussian elimination with partial pivoting
    for (int col = 0; col < m; ++col) {
        // Pivot
        int mr = col;
        for (int row = col + 1; row < m; ++row) {
            if (std::abs(A[static_cast<size_t>(row)][static_cast<size_t>(col)]) >
                std::abs(A[static_cast<size_t>(mr)][static_cast<size_t>(col)]))
                mr = row;
        }
        if (mr != col) {
            std::swap(A[static_cast<size_t>(col)], A[static_cast<size_t>(mr)]);
            std::swap(b[static_cast<size_t>(col)], b[static_cast<size_t>(mr)]);
        }

        double piv = A[static_cast<size_t>(col)][static_cast<size_t>(col)];
        if (std::abs(piv) < 1e-15) continue;

        for (int row = col + 1; row < m; ++row) {
            double factor = A[static_cast<size_t>(row)][static_cast<size_t>(col)] / piv;
            for (int k = col; k < m; ++k)
                A[static_cast<size_t>(row)][static_cast<size_t>(k)] -=
                    factor * A[static_cast<size_t>(col)][static_cast<size_t>(k)];
            b[static_cast<size_t>(row)] -= factor * b[static_cast<size_t>(col)];
        }
    }

    // Back substitution  (coeffs[0] = intercept, coeffs[1] = slope, …)
    std::vector<double> coeffs(static_cast<size_t>(m), 0.0);
    for (int i = m - 1; i >= 0; --i) {
        double s = b[static_cast<size_t>(i)];
        for (int j = i + 1; j < m; ++j)
            s -= A[static_cast<size_t>(i)][static_cast<size_t>(j)] *
                 coeffs[static_cast<size_t>(j)];
        double piv = A[static_cast<size_t>(i)][static_cast<size_t>(i)];
        coeffs[static_cast<size_t>(i)] = (std::abs(piv) > 1e-15) ? s / piv : 0.0;
    }

    return coeffs;   // [intercept, slope, quadratic, …]
}

double MathUtil::polyval(const std::vector<double>& coeffs, double x) {
    // Horner  p(x) = c0 + c1*x + c2*x² + …
    double r = 0.0;
    for (auto it = coeffs.rbegin(); it != coeffs.rend(); ++it)
        r = r * x + *it;
    return r;
}

// ===========================================================================
// Anomaly / peak detection
// ===========================================================================

std::vector<double> MathUtil::z_scores(const std::vector<double>& v) {
    double m = mean(v);
    double s = stddev(v);
    std::vector<double> z(v.size(), 0.0);
    if (s == 0.0) return z;
    for (size_t i = 0; i < v.size(); ++i)
        z[i] = (v[i] - m) / s;
    return z;
}

std::vector<size_t> MathUtil::find_anomalies(const std::vector<double>& v,
                                              double threshold) {
    auto z = z_scores(v);
    std::vector<size_t> out;
    for (size_t i = 0; i < z.size(); ++i)
        if (std::abs(z[i]) > threshold)
            out.push_back(i);
    return out;
}

std::vector<size_t> MathUtil::find_peaks(const std::vector<double>& v,
                                          size_t distance) {
    std::vector<size_t> peaks;
    if (v.size() < 3) return peaks;
    for (size_t i = 1; i + 1 < v.size(); ++i) {
        if (v[i] > v[i - 1] && v[i] > v[i + 1]) {
            if (peaks.empty() || i - peaks.back() >= distance)
                peaks.push_back(i);
        }
    }
    return peaks;
}

// ===========================================================================
// Time-series helpers
// ===========================================================================

std::vector<double> MathUtil::detrend(const std::vector<double>& v) {
    if (v.size() < 2) return v;
    std::vector<double> idx(v.size());
    for (size_t i = 0; i < v.size(); ++i)
        idx[i] = static_cast<double>(i);

    auto lr = linear_regression(idx, v);
    std::vector<double> residual(v.size());
    for (size_t i = 0; i < v.size(); ++i)
        residual[i] = v[i] - (lr.slope * static_cast<double>(i) + lr.intercept);
    return residual;
}

std::vector<double> MathUtil::seasonal_component(const std::vector<double>& v,
                                                  size_t period) {
    if (v.empty() || period == 0) return {};

    std::vector<double> s(period, 0.0);
    std::vector<size_t> cnt(period, 0);

    for (size_t i = 0; i < v.size(); ++i) {
        s[i % period] += v[i];
        cnt[i % period]++;
    }

    for (size_t i = 0; i < period; ++i) {
        if (cnt[i] > 0)
            s[i] /= static_cast<double>(cnt[i]);
    }

    // Centre (mean zero)
    double sm = mean(s);
    for (auto& x : s) x -= sm;

    return s;
}

ForecastResult MathUtil::forecast(const std::vector<double>& values,
                                   size_t horizon,
                                   size_t seasonal_period) {
    ForecastResult res;
    if (values.empty() || horizon == 0) return res;

    size_t n = values.size();
    std::vector<double> idx(n);
    for (size_t i = 0; i < n; ++i)
        idx[i] = static_cast<double>(i);

    auto lr = linear_regression(idx, values);

    // Residual standard deviation
    double resid_sq = 0.0;
    for (size_t i = 0; i < n; ++i) {
        double fit = lr.slope * static_cast<double>(i) + lr.intercept;
        double d = values[i] - fit;
        resid_sq += d * d;
    }
    double resid_std = std::sqrt(resid_sq / static_cast<double>(n));

    if (n < seasonal_period * 2) {
        // ---- Linear extrapolation only ----
        res.values.resize(horizon);
        res.lower_ci.resize(horizon);
        res.upper_ci.resize(horizon);
        for (size_t i = 0; i < horizon; ++i) {
            double t = static_cast<double>(n + i);
            double pred = lr.slope * t + lr.intercept;
            res.values[i]   = pred;
            res.lower_ci[i] = pred - 1.96 * resid_std;
            res.upper_ci[i] = pred + 1.96 * resid_std;
        }
    } else {
        // ---- Detrend + seasonal + linear trend ----
        auto detrended   = detrend(values);
        auto seasonal    = seasonal_component(detrended, seasonal_period);

        // Residuals after removing seasonal
        std::vector<double> residuals(n);
        for (size_t i = 0; i < n; ++i)
            residuals[i] = detrended[i] - seasonal[i % seasonal_period];

        double rss = 0.0;
        for (double r : residuals) rss += r * r;
        double rstd = std::sqrt(rss / static_cast<double>(n));

        res.values.resize(horizon);
        res.lower_ci.resize(horizon);
        res.upper_ci.resize(horizon);
        for (size_t i = 0; i < horizon; ++i) {
            double t    = static_cast<double>(n + i);
            double trend = lr.slope * t + lr.intercept;
            double seas  = seasonal[(n + i) % seasonal_period];
            double pred  = trend + seas;
            res.values[i]   = pred;
            res.lower_ci[i] = pred - 1.96 * rstd;
            res.upper_ci[i] = pred + 1.96 * rstd;
        }
    }

    return res;
}

} // namespace haql_insight
