//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/name.hpp>

#include <boost/core/lightweight_test.hpp>

#include <initializer_list>
#include <string>
#include <vector>

namespace dns = boost::dns;

using bytes = std::vector<unsigned char>;

static bytes b(std::initializer_list<int> v)
{
    bytes out;
    for (int x : v) {
        out.push_back(static_cast<unsigned char>(x));
    }
    return out;
}

// Appends the uncompressed wire form of `name` and returns it, or an empty
// vector with `ec` set.
static bytes encode(const std::string& name, boost::system::error_code& ec)
{
    bytes out;
    ec = dns::encode_name(name, out);
    return out;
}

static void test_encode()
{
    boost::system::error_code ec;

    BOOST_TEST(encode("example.com", ec) ==
               b({7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}));
    BOOST_TEST(!ec);
    BOOST_TEST(encode("example.com.", ec) == encode("example.com", ec));
    BOOST_TEST(encode("", ec) == b({0}));
    BOOST_TEST(!ec);
    BOOST_TEST(encode(".", ec) == b({0}));
    BOOST_TEST(!ec);
    BOOST_TEST(encode("a", ec) == b({1, 'a', 0}));
    BOOST_TEST(encode("a.", ec) == b({1, 'a', 0}));

    // Case is preserved on the wire.
    BOOST_TEST(encode("ExAmple", ec) == b({7, 'E', 'x', 'A', 'm', 'p', 'l', 'e', 0}));

    // Escapes: \. \\ and \DDD.
    BOOST_TEST(encode("a\\.b.c", ec) == b({3, 'a', '.', 'b', 1, 'c', 0}));
    BOOST_TEST(encode("a\\\\b", ec) == b({3, 'a', '\\', 'b', 0}));
    BOOST_TEST(encode("\\065\\000\\255", ec) == b({3, 'A', 0, 255, 0}));
    BOOST_TEST(encode("x\\-y", ec) == b({3, 'x', '-', 'y', 0}));

    // Appends after existing content and leaves it alone on failure.
    {
        bytes out = b({1, 2, 3});
        BOOST_TEST(!dns::encode_name("a", out));
        BOOST_TEST(out == b({1, 2, 3, 1, 'a', 0}));
        BOOST_TEST(dns::encode_name("a..b", out) == dns::error::invalid_name);
        BOOST_TEST(out == b({1, 2, 3, 1, 'a', 0}));
    }

    // Labels of 63 bytes are the longest allowed.
    const std::string l63(63, 'a');
    BOOST_TEST(!ec);
    encode(l63, ec);
    BOOST_TEST(!ec);
    encode(l63 + "a", ec);
    BOOST_TEST(ec == dns::error::invalid_name);
    encode("x." + l63 + "a.y", ec);
    BOOST_TEST(ec == dns::error::invalid_name);

    // Wire form of 255 bytes is the longest allowed: 63.63.63.61 is 253 characters.
    const std::string longest = l63 + "." + l63 + "." + l63 + "." + std::string(61, 'b');
    BOOST_TEST_EQ(longest.size(), 253u);
    BOOST_TEST_EQ(encode(longest, ec).size(), 255u);
    BOOST_TEST(!ec);
    BOOST_TEST_EQ(encode(longest + ".", ec).size(), 255u);
    BOOST_TEST(!ec);
    encode(l63 + "." + l63 + "." + l63 + "." + std::string(62, 'b'), ec);
    BOOST_TEST(ec == dns::error::name_too_long);
    // Escapes count as one byte: 61 escaped bytes still fit.
    std::string escaped = l63 + "." + l63 + "." + l63 + ".";
    for (int i = 0; i < 61; ++i) {
        escaped += "\\046";
    }
    BOOST_TEST_EQ(encode(escaped, ec).size(), 255u);
    BOOST_TEST(!ec);

    // Invalid presentation forms.
    const char* const invalid[] = {
        "a..b", ".a", "..", "a.b..", "\\", "a\\", "\\1", "\\12", "\\1a", "\\12a", "\\256", "\\999",
    };
    for (const char* s : invalid) {
        encode(s, ec);
        BOOST_TEST(ec == dns::error::invalid_name);
        BOOST_TEST(dns::validate_name(s) == dns::error::invalid_name);
    }
    BOOST_TEST(!dns::validate_name("example.com"));
    BOOST_TEST(!dns::validate_name("."));
    BOOST_TEST(dns::validate_name(longest + "b") == dns::error::name_too_long);
}

static void test_decode()
{
    std::string out;

    // Plain names.
    {
        const bytes m = b({7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
        auto r = dns::decode_name(m, 0, out);
        BOOST_TEST(r.has_value());
        BOOST_TEST_EQ(*r, 13u);
        BOOST_TEST_EQ(out, "example.com");
        auto s = dns::skip_name(m, 0);
        BOOST_TEST(s.has_value() && *s == 13u);
    }
    {
        const bytes m = b({0});
        out.clear();
        auto r = dns::decode_name(m, 0, out);
        BOOST_TEST(r.has_value() && *r == 1u);
        BOOST_TEST_EQ(out, ".");
    }
    // Case is preserved.
    {
        const bytes m = b({2, 'A', 'b', 0});
        out.clear();
        BOOST_TEST(dns::decode_name(m, 0, out).has_value());
        BOOST_TEST_EQ(out, "Ab");
    }
    // Decoding appends.
    {
        const bytes m = b({1, 'x', 0});
        out = "pre:";
        BOOST_TEST(dns::decode_name(m, 0, out).has_value());
        BOOST_TEST_EQ(out, "pre:x");
    }
    // Escaping of special and non-printable bytes.
    {
        const bytes m = b({6, 'a', '.', 'b', '\\', 1, ' ', 2, 0x7F, 0xFF, 0});
        out.clear();
        BOOST_TEST(dns::decode_name(m, 0, out).has_value());
        BOOST_TEST_EQ(out, "a\\.b\\\\\\001\\032.\\127\\255");
        // and the result encodes back to the same wire bytes
        bytes again;
        BOOST_TEST(!dns::encode_name(out, again));
        BOOST_TEST(again == m);
    }

    // Compression: a pointer back to an earlier name, and a name whose tail
    // is a pointer.
    {
        //  0: 7 example 3 com 0           (13 bytes)
        // 13: 3 www C0 00                 -> www.example.com, ends at 19
        // 19: C0 0D                       -> www.example.com, ends at 21
        // 21: 3 ftp C0 08                 -> ftp.com (points into the middle), ends at 27
        bytes m = b({7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
        m.insert(m.end(), {3, 'w', 'w', 'w', 0xC0, 0x00});
        m.insert(m.end(), {0xC0, 0x0D});
        m.insert(m.end(), {3, 'f', 't', 'p', 0xC0, 0x08});
        BOOST_TEST_EQ(m.size(), 27u);

        out.clear();
        auto r = dns::decode_name(m, 13, out);
        BOOST_TEST(r.has_value() && *r == 19u);
        BOOST_TEST_EQ(out, "www.example.com");
        BOOST_TEST(dns::skip_name(m, 13).has_value() && *dns::skip_name(m, 13) == 19u);

        out.clear();
        r = dns::decode_name(m, 19, out);
        BOOST_TEST(r.has_value() && *r == 21u);
        BOOST_TEST_EQ(out, "www.example.com");

        out.clear();
        r = dns::decode_name(m, 21, out);
        BOOST_TEST(r.has_value() && *r == 27u);
        BOOST_TEST_EQ(out, "ftp.com");
    }

    // Malformed input, every row must fail the same way from decode_name and skip_name.
    struct row {
        const char* what;
        bytes m;
        std::size_t offset;
    };
    const row bad[] = {
        {"empty", {}, 0},
        {"offset past end", b({0}), 1},
        {"missing terminator", b({3, 'c', 'o', 'm'}), 0},
        {"label runs past end", b({5, 'c', 'o', 'm', 0}), 0},
        {"lone pointer byte", b({0xC0}), 0},
        {"self pointer", b({0xC0, 0x00}), 0},
        {"forward pointer", b({0xC0, 0x02, 1, 'a', 0}), 0},
        {"pointer to itself after a label", b({1, 'a', 0xC0, 0x02}), 0},
        {"pointer loop through a label", b({1, 'a', 0xC0, 0x00}), 0},
        {"label type 0x40", b({0x40, 0}), 0},
        {"label type 0x80", b({0x80, 0}), 0},
        {"pointer target past end", b({1, 'a', 0, 0xC3, 0xFF}), 3},
    };
    for (const row& r : bad) {
        out = "keep";
        auto d = dns::decode_name(r.m, r.offset, out);
        BOOST_TEST(d.has_error());
        if (d.has_error()) {
            BOOST_TEST(d.error() == dns::error::malformed_reply);
        }
        BOOST_TEST_EQ(out, "keep"); // unchanged on failure
        auto s = dns::skip_name(r.m, r.offset);
        BOOST_TEST(s.has_error());
    }

    // A name over 255 wire bytes is rejected even when every label is legal,
    // including when pointers assemble it.
    {
        bytes m;
        for (int i = 0; i < 4; ++i) {
            m.push_back(63);
            m.insert(m.end(), 63, static_cast<unsigned char>('a'));
        }
        m.push_back(0); // 4 * 64 + 1 = 257 bytes
        BOOST_TEST(dns::decode_name(m, 0, out).has_error());
        BOOST_TEST(dns::skip_name(m, 0).has_error());

        bytes ok;
        for (int i = 0; i < 3; ++i) {
            ok.push_back(63);
            ok.insert(ok.end(), 63, static_cast<unsigned char>('a'));
        }
        ok.push_back(61);
        ok.insert(ok.end(), 61, static_cast<unsigned char>('b'));
        ok.push_back(0); // 255 bytes exactly
        out.clear();
        BOOST_TEST(dns::decode_name(ok, 0, out).has_value());
        BOOST_TEST_EQ(out.size(), 253u);

        // Two labels via a pointer: 63 bytes direct + pointer to the 255-byte name.
        bytes via = ok;
        via.push_back(1);
        via.push_back(static_cast<unsigned char>('z'));
        via.push_back(0xC0);
        via.push_back(0x00);
        BOOST_TEST(dns::decode_name(via, 255, out).has_error());
    }

    // A chain of pointers longer than the cap is rejected, while a chain
    // within it is accepted.
    {
        // Each 2-byte pointer points to the one before it; the first points
        // to a terminating zero at offset 0.
        bytes m = b({0});
        for (std::size_t i = 0; i < 200; ++i) {
            const std::size_t target = i == 0 ? 0 : 1 + 2 * (i - 1);
            m.push_back(static_cast<unsigned char>(0xC0 | (target >> 8)));
            m.push_back(static_cast<unsigned char>(target & 0xFF));
        }
        out.clear();
        BOOST_TEST(dns::decode_name(m, 1 + 2 * 100, out).has_value()); // 101 hops
        BOOST_TEST(dns::decode_name(m, 1 + 2 * 199, out).has_error()); // 200 hops
    }
}

static void test_compare()
{
    BOOST_TEST(dns::name_equal("example.com", "EXAMPLE.COM"));
    BOOST_TEST(dns::name_equal("example.com", "example.com."));
    BOOST_TEST(dns::name_equal("Example.Com.", "example.com"));
    BOOST_TEST(dns::name_equal(".", ""));
    BOOST_TEST(dns::name_equal("", "."));
    BOOST_TEST(dns::name_equal("\\065", "a"));
    BOOST_TEST(dns::name_equal("a\\.b", "A\\046B"));
    BOOST_TEST(!dns::name_equal("example.com", "example.org"));
    BOOST_TEST(!dns::name_equal("example.com", "www.example.com"));
    BOOST_TEST(!dns::name_equal("a.b", "a\\.b"));
    BOOST_TEST(!dns::name_equal("a..b", "a..b")); // invalid never equals
    BOOST_TEST(!dns::name_equal("", "a"));

    auto c = dns::canonical_name("WWW.Example.COM.");
    BOOST_TEST(c.has_value());
    BOOST_TEST_EQ(*c, "www.example.com");
    c = dns::canonical_name("\\065\\066c");
    BOOST_TEST(c.has_value() && *c == "abc");
    c = dns::canonical_name("a\\.B");
    BOOST_TEST(c.has_value() && *c == "a\\.b");
    c = dns::canonical_name("");
    BOOST_TEST(c.has_value() && *c == ".");
    c = dns::canonical_name("x..y");
    BOOST_TEST(c.has_error() && c.error() == dns::error::invalid_name);
}

int main()
{
    test_encode();
    test_decode();
    test_compare();
    return boost::report_errors();
}
