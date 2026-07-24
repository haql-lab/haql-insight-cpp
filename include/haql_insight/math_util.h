#pragma once

#include <vector>
#include <string>
#include <utility>

namespace haql_insight {

struct LinRegResult {
    double slope{0};
    double intercept{0};
    double r_squared{0};
    double p_value{0};
    double std_err{0};
};

struct ForecastResult {
    std::vector<double> values;
    std::vector<double> lower_ci;
    std::vector<double> upper_ci;
};

class MathUtil {
public:
    static double mean(const std::vector<double>& v);
    static double stddev(const std::vector<double>& v);
    static double min(const std::vector<double>& v);
    static double max(const std::vector<double>& v);
    static double percentile(const std::vector<double>& v, double p);
    static double skewness(const std::vector<double>& v);
    static double kurtosis(const std::vector<double>& v);

    static LinRegResult linear_regression(const std::vector<double>& x, const std::vector<double>& y);
    static std::vector<double> polyfit(const std::vector<double>& x, const std::vector<double>& y, int degree);
    static double polyval(const std::vector<double>& coeffs, double x);

    static std::vector<double> z_scores(const std::vector<double>& v);
    static std::vector<size_t> find_anomalies(const std::vector<double>& v, double threshold = 3.0);
    static std::vector<size_t> find_peaks(const std::vector<double>& v, size_t distance = 1);

    static std::vector<double> detrend(const std::vector<double>& v);
    static std::vector<double> seasonal_component(const std::vector<double>& v, size_t period);
    static ForecastResult forecast(const std::vector<double>& values, size_t horizon, size_t seasonal_period = 24);
};

} // namespace haql_insight
