#pragma once

#include <cmath>
#include <cstdint>
#include <string_view>

namespace oxnb::kv {

// Redis-compatible 52-bit WGS84 Geohash & Haversine Distance (Pure C++20, Zero Dependencies)
struct GeoCodec {
    static constexpr double kLatMin = -85.05112878;
    static constexpr double kLatMax =  85.05112878;
    static constexpr double kLonMin = -180.0;
    static constexpr double kLonMax =  180.0;
    static constexpr double kEarthRadiusM = 6372797.560856;
    static constexpr double kDegToRad = 0.017453292519943295769236907684886;

    static bool valid_coords(double lon, double lat) noexcept {
        return std::isfinite(lon) && std::isfinite(lat) &&
               lon >= kLonMin && lon <= kLonMax &&
               lat >= kLatMin && lat <= kLatMax;
    }

    static uint64_t interleave64(uint32_t xlo, uint32_t ylo) noexcept {
        static constexpr uint64_t B[] = {
            0x5555555555555555ULL, 0x3333333333333333ULL,
            0x0F0F0F0F0F0F0F0FULL, 0x00FF00FF00FF00FFULL,
            0x0000FFFF0000FFFFULL
        };
        static constexpr unsigned S[] = {1, 2, 4, 8, 16};
        uint64_t x = xlo;
        uint64_t y = ylo;
        x = (x | (x << S[4])) & B[4];
        y = (y | (y << S[4])) & B[4];
        x = (x | (x << S[3])) & B[3];
        y = (y | (y << S[3])) & B[3];
        x = (x | (x << S[2])) & B[2];
        y = (y | (y << S[2])) & B[2];
        x = (x | (x << S[1])) & B[1];
        y = (y | (y << S[1])) & B[1];
        x = (x | (x << S[0])) & B[0];
        y = (y | (y << S[0])) & B[0];
        return x | (y << 1);
    }

    static void deinterleave64(uint64_t interleaved, uint32_t& xlo, uint32_t& ylo) noexcept {
        static constexpr uint64_t B[] = {
            0x5555555555555555ULL, 0x3333333333333333ULL,
            0x0F0F0F0F0F0F0F0FULL, 0x00FF00FF00FF00FFULL,
            0x0000FFFF0000FFFFULL, 0x00000000FFFFFFFFULL
        };
        static constexpr unsigned S[] = {0, 1, 2, 4, 8, 16};
        uint64_t x = interleaved;
        uint64_t y = interleaved >> 1;
        x = (x | (x >> S[0])) & B[0];
        y = (y | (y >> S[0])) & B[0];
        x = (x | (x >> S[1])) & B[1];
        y = (y | (y >> S[1])) & B[1];
        x = (x | (x >> S[2])) & B[2];
        y = (y | (y >> S[2])) & B[2];
        x = (x | (x >> S[3])) & B[3];
        y = (y | (y >> S[3])) & B[3];
        x = (x | (x >> S[4])) & B[4];
        y = (y | (y >> S[4])) & B[4];
        x = (x | (x >> S[5])) & B[5];
        y = (y | (y >> S[5])) & B[5];
        xlo = static_cast<uint32_t>(x);
        ylo = static_cast<uint32_t>(y);
    }

    // Encode (lon, lat) -> 52-bit integer stored losslessly in IEEE-754 double
    static uint64_t encode_52bit(double lon, double lat) noexcept {
        double lat_off = (lat - kLatMin) / (kLatMax - kLatMin);
        double lon_off = (lon - kLonMin) / (kLonMax - kLonMin);
        if (lat_off < 0.0) lat_off = 0.0;
        if (lat_off > 1.0) lat_off = 1.0;
        if (lon_off < 0.0) lon_off = 0.0;
        if (lon_off > 1.0) lon_off = 1.0;
        constexpr double kScale = static_cast<double>(1ULL << 26);
        uint32_t ilat = static_cast<uint32_t>(lat_off * kScale);
        uint32_t ilon = static_cast<uint32_t>(lon_off * kScale);
        if (ilat >= (1U << 26)) ilat = (1U << 26) - 1;
        if (ilon >= (1U << 26)) ilon = (1U << 26) - 1;
        return interleave64(ilat, ilon);
    }

    static void decode_52bit(uint64_t bits, double& out_lon, double& out_lat) noexcept {
        uint32_t ilat = 0, ilon = 0;
        deinterleave64(bits, ilat, ilon);
        constexpr double kScale = static_cast<double>(1ULL << 26);
        double lat_min = kLatMin + (static_cast<double>(ilat) / kScale) * (kLatMax - kLatMin);
        double lat_max = kLatMin + (static_cast<double>(ilat + 1) / kScale) * (kLatMax - kLatMin);
        double lon_min = kLonMin + (static_cast<double>(ilon) / kScale) * (kLonMax - kLonMin);
        double lon_max = kLonMin + (static_cast<double>(ilon + 1) / kScale) * (kLonMax - kLonMin);
        out_lat = 0.5 * (lat_min + lat_max);
        out_lon = 0.5 * (lon_min + lon_max);
    }

    static double haversine_meters(double lon1, double lat1, double lon2, double lat2) noexcept {
        double dlat = (lat2 - lat1) * kDegToRad;
        double dlon = (lon2 - lon1) * kDegToRad;
        double a = std::sin(dlat * 0.5) * std::sin(dlat * 0.5) +
                   std::cos(lat1 * kDegToRad) * std::cos(lat2 * kDegToRad) *
                   std::sin(dlon * 0.5) * std::sin(dlon * 0.5);
        double c = 2.0 * std::asin(std::min(1.0, std::sqrt(a)));
        return kEarthRadiusM * c;
    }

    static bool unit_to_meters(std::string_view unit, double& factor) noexcept {
        if (unit == "m" || unit == "M")   { factor = 1.0; return true; }
        if (unit == "km" || unit == "KM") { factor = 1000.0; return true; }
        if (unit == "mi" || unit == "MI") { factor = 1609.34; return true; }
        if (unit == "ft" || unit == "FT") { factor = 0.3048; return true; }
        return false;
    }
};

} // namespace oxnb::kv
