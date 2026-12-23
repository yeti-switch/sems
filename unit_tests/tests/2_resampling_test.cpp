#include <gtest/gtest.h>

#include "AmAudio.h"

#ifdef USE_LIBSAMPLERATE

#include <samplerate.h>

#include <cmath>
#include <cstring>
#include <memory>
#include <new>
#include <vector>

// AmLibSamplerateResamplingState: band-limited by default (sems.conf
// resampling_quality), silence at the start of a stream

namespace {

struct ConverterGuard {
    int saved = AmAudio::resamplingConverter();
    ~ConverterGuard() { AmAudio::setResamplingConverter(saved); }
};

// a tone of f Hz at rate, 20 ms blocks through one resampling state to out_rate;
// the RMS (dBFS) of the output after the first 100 ms
double resampled_rms_dbfs(double f, unsigned rate, unsigned out_rate)
{
    AmLibSamplerateResamplingState st;
    const unsigned                 in_block = rate / 50;
    std::vector<short>             buf(in_block * 8);
    std::vector<short>             out;
    for (unsigned b = 0, n = 0; b < 50; ++b) {
        for (unsigned i = 0; i < in_block; ++i, ++n)
            buf[i] = static_cast<short>(16000 * std::sin(2 * M_PI * f * n / rate));
        unsigned bytes = st.resample(reinterpret_cast<unsigned char *>(buf.data()), in_block * sizeof(short),
                                     static_cast<double>(out_rate) / rate);
        out.insert(out.end(), buf.begin(), buf.begin() + bytes / sizeof(short));
    }
    double   sum  = 0;
    unsigned skip = out_rate / 10, n = 0;
    for (unsigned i = skip; i < out.size(); ++i, ++n)
        sum += static_cast<double>(out[i]) * out[i];
    return 20 * std::log10(std::sqrt(sum / n) / 32768.0 + 1e-12);
}

} // namespace

TEST(Resampling, NoAliasWhenDownsampling)
{
    ConverterGuard guard;
    AmAudio::setResamplingConverter(SRC_SINC_FASTEST);
    // a 10 kHz tone has no place at 8 kHz: it must not fold back into the band
    EXPECT_LT(resampled_rms_dbfs(10000, 32000, 8000), -60.0);
    // a 1 kHz tone passes (16000 peak: -9.2 dBFS RMS)
    EXPECT_NEAR(resampled_rms_dbfs(1000, 32000, 8000), -9.2, 1.0);
    EXPECT_NEAR(resampled_rms_dbfs(1000, 16000, 8000), -9.2, 1.0);
}

TEST(Resampling, LinearAliases)
{
    // the old converter, still available as resampling_quality = linear
    ConverterGuard guard;
    AmAudio::setResamplingConverter(SRC_LINEAR);
    EXPECT_GT(resampled_rms_dbfs(10000, 32000, 8000), -30.0);
}

TEST(Resampling, SilenceAtStreamStart)
{
    // the converter's delay at the start of a stream: what it does not
    // deliver yet is silence, not the buffer's previous contents
    ConverterGuard guard;
    AmAudio::setResamplingConverter(SRC_SINC_FASTEST);
    auto mem = std::unique_ptr<unsigned char[]>(new unsigned char[sizeof(AmLibSamplerateResamplingState)]);
    memset(mem.get(), 0x55, sizeof(AmLibSamplerateResamplingState));
    auto              *st = new (mem.get()) AmLibSamplerateResamplingState();
    std::vector<short> buf(160 * 8, 0);
    unsigned           bytes = st->resample(reinterpret_cast<unsigned char *>(buf.data()), 640 * sizeof(short), 0.25);
    for (unsigned i = 0; i < bytes / sizeof(short); ++i)
        ASSERT_EQ(buf[i], 0) << "sample " << i;
    st->~AmLibSamplerateResamplingState();
}

#endif
