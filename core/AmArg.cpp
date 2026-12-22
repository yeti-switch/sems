/*
 * Copyright (C) 2002-2003 Fhg Fokus
 *
 * This file is part of SEMS, a free SIP media server.
 *
 * SEMS is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version. This program is released under
 * the GPL with the additional exemption that compiling, linking,
 * and/or using OpenSSL is allowed.
 *
 * For a license to use the SEMS software under conditions
 * other than those described here, or to purchase support for this
 * software, please contact iptel.org by e-mail at the following addresses:
 *    info@iptel.org
 *
 * SEMS is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "AmArg.h"
#include "log.h"
#include "AmUtils.h"
#include <limits>

#ifdef USE_AMARG_STATISTICS
#include "AmStatistics.h"
AtomicCounter &amargsize = stat_group(Gauge, "core", "amarg_memory").addAtomicCounter();

#define INC_AMARGSIZE(s) amargsize.inc(s)
#define DEC_AMARGSIZE(s) amargsize.dec(s)

#define INC_AMARGSTRUCT_SIZE(v_struct)                                                                                 \
    for (auto &it : *v_struct) {                                                                                       \
        INC_AMARGSIZE(strlen(it.first.c_str()));                                                                       \
    }

#define DEC_AMARGSTRUCT_SIZE(v_struct)                                                                                 \
    for (auto &it : *v_struct) {                                                                                       \
        DEC_AMARGSIZE(strlen(it.first.c_str()));                                                                       \
    }

#define INC_IF_AMARGSIZE(key)                                                                                          \
    if (!hasMember(key))                                                                                               \
        INC_AMARGSIZE(strlen(key));

#define DEC_IF_AMARGSIZE(name)                                                                                         \
    if (hasMember(name))                                                                                               \
        DEC_AMARGSIZE(strlen(name));
#else
#define INC_AMARGSIZE(s)
#define DEC_AMARGSIZE(s)
#define INC_AMARGSTRUCT_SIZE(v_struct)
#define DEC_AMARGSTRUCT_SIZE(v_struct)
#define INC_IF_AMARGSIZE(key)
#define DEC_IF_AMARGSIZE(key)
#endif /*USE_AMARG_STATISTICS*/


// ArgBlob

ArgBlob::ArgBlob()
    : data(nullptr)
    , len(0)
{
    INC_AMARGSIZE(sizeof(*this));
}

ArgBlob::ArgBlob(const ArgBlob &a)
{
    len  = a.len;
    data = malloc(len);
    if (data)
        memcpy(data, a.data, len);
    INC_AMARGSIZE(sizeof(*this) + len);
}

ArgBlob::ArgBlob(const void *_data, int _len)
{
    len  = _len;
    data = malloc(len);
    if (data)
        memcpy(data, _data, len);
    INC_AMARGSIZE(sizeof(*this) + _len);
}

ArgBlob::~ArgBlob()
{
    if (data)
        free(data);
    DEC_AMARGSIZE(sizeof(*this) + len);
}

// AmArg::ValueRef

AmArg::ValueRef::ValueRef(AmObject *arg)
    : arg_ptr(arg)
{
}

void AmArg::ValueRef::on_destroy()
{
    delete arg_ptr;
}

AmArg &AmArg::ValueRef::arg() const
{
    DBG("arg(): arg_ptr: %p, arg_ptr, amarg: %p", arg_ptr, dynamic_cast<AmArg *>(arg_ptr));
    return *dynamic_cast<AmArg *>(arg_ptr);
}

// AmArg

void AmArg::invalidate()
{
    switch (_data.index()) {
    case CStr:
    {
        const auto cstr = std::get<CStr>(_data);
        DEC_AMARGSIZE(strlen(cstr));
        free(reinterpret_cast<void *>(cstr));
    } break;
    case Array: delete std::get<Array>(_data); break;
    case Struct:
    {
        const auto s = std::get<Struct>(_data);
        DEC_AMARGSTRUCT_SIZE(s);
        delete s;
    } break;
    case Blob:      delete std::get<Blob>(_data); break;
    case Reference: dec_ref(std::get<Reference>(_data)); break;
    }
    _data = std::monostate();
}

AmArg::AmArg()
    : _data(std::monostate())
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const AmArg &v)
{
    *this = v;
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const int &v)
    : _data(static_cast<long int>(v))
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const long int &v)
    : _data(v)
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const unsigned int &v)
    : _data(static_cast<long long int>(v))
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const long unsigned int &v)
    : _data(static_cast<long long int>(v))
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const long long int &v)
    : _data(v)
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const bool &v)
    : _data(!!v)
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const double &v)
    : _data(v)
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const char *v)
    : _data(strdup(v))
{
    INC_AMARGSIZE(sizeof(*this) + strlen(v));
}

AmArg::AmArg(const string &v)
    : _data(strdup(v.c_str()))
{
    INC_AMARGSIZE(sizeof(*this) + strlen(v.c_str()));
}

AmArg::AmArg(const ArgBlob v)
    : _data(new ArgBlob(v))
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(AmObject *v, bool reference)
{
    if (reference) {
        auto ref = new ValueRef(v);
        inc_ref(ref);
        _data = ref;
    } else {
        _data = v;
    }
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(AmDynInvoke *v)
    : _data(v)
{
    INC_AMARGSIZE(sizeof(*this));
}

AmArg::AmArg(const std::map<std::string, std::string> &v)
{
    assertStruct();
    INC_AMARGSIZE(sizeof(*this));
    auto &s = *std::get<Struct>(_data);
    for (const auto &[name, val] : v) {
        INC_AMARGSIZE(strlen(name.c_str()));
        s[name] = AmArg(val.c_str());
    }
}

AmArg::AmArg(const std::map<std::string, AmArg> &v)
{
    assertStruct();
    INC_AMARGSIZE(sizeof(*this));
    auto &s = *std::get<Struct>(_data);
    for (const auto &[name, val] : v) {
        INC_AMARGSIZE(strlen(name.c_str()));
        s[name] = val;
    }
}

AmArg::AmArg(const std::vector<std::string> &v)
{
    assertArray();
    INC_AMARGSIZE(sizeof(*this));
    auto &a = *std::get<Array>(_data);
    for (const auto &val : v) {
        a.push_back(val.c_str());
    }
}

AmArg::AmArg(const std::vector<int> &v)
{
    assertArray(0);
    INC_AMARGSIZE(sizeof(*this));
    auto &a = *std::get<Array>(_data);
    for (const auto &val : v) {
        a.push_back(AmArg(val));
    }
}

AmArg::AmArg(const std::vector<double> &v)
{
    assertArray(0);
    INC_AMARGSIZE(sizeof(*this));
    auto &a = *std::get<Array>(_data);
    for (const auto &val : v) {
        a.push_back(AmArg(val));
    }
}

AmArg &AmArg::operator=(const AmArg &v)
{
    if (this == &v) [[unlikely]]
        return *this;

    invalidate();

    _data = v._data;
    switch (_data.index()) {
    case CStr:
    {
        auto &s = std::get<CStr>(_data);
        INC_AMARGSIZE(strlen(s));
        s = strdup(s);
    } break;
    case Array:
    {
        auto &a = std::get<Array>(_data);
        a       = new ValueArray(*a);
    } break;
    case Struct:
    {
        auto &s = std::get<Struct>(_data);
        INC_AMARGSTRUCT_SIZE(s)
        s = new ValueStruct(*s);
    } break;
    case Blob:
    {
        auto &b = std::get<Blob>(_data);
        b       = new ArgBlob(*b);
    } break;
    case Reference: inc_ref(std::get<Reference>(_data)); break;
    }

    return *this;
}

AmArg::~AmArg()
{
    invalidate();
    DEC_AMARGSIZE(sizeof(*this));
}

void AmArg::clear()
{
    invalidate();
}

void AmArg::assertArray()
{
    switch (_data.index()) {
    case Array: break;
    case Undef: _data = new ValueArray(); break;
    default:    throw TypeMismatchException();
    }
}


void AmArg::assertArray(size_t s)
{
    switch (_data.index()) {
    case Array: break;
    case Undef: _data = new ValueArray(); break;
    default:    throw TypeMismatchException();
    }

    auto &a = *std::get<Array>(_data);
    if (a.size() < s)
        a.resize(s);
}

void AmArg::assertArray() const
{
    if (Array != _data.index())
        throw TypeMismatchException();
}

void AmArg::assertStruct()
{
    switch (_data.index()) {
    case Struct: break;
    case Undef:  _data = new ValueStruct(); break;
    default:     throw TypeMismatchException();
    }
}

void AmArg::assertStruct() const
{
    if (Struct != _data.index())
        throw TypeMismatchException();
}

void AmArg::assertType(Type expected_type) const
{
    if (_data.index() != expected_type) {
        ERROR("type mismatch: expected: %d; received: %d.", expected_type, _data.index());
        throw TypeMismatchException();
    }
}

bool AmArg::isNumber() const
{
    switch (_data.index()) {
    case Int:
    case LongLong:
    case Double:   return true;
    default:       break;
    }
    return false;
}

void AmArg::setBorrowedPointer(AmObject *v)
{
    invalidate();
    _data = v;
}

AmArg &AmArg::getReferencedValue() const
{
    if (Reference != _data.index())
        throw TypeMismatchException();
    return std::get<Reference>(_data)->arg();
}

size_t AmArg::getAllocatedSize() const
{
    size_t ret = sizeof(*this);
    switch (_data.index()) {
    case CStr: ret += strlen(std::get<CStr>(_data)); break;
    case Blob:
    {
        const auto &b = *std::get<Blob>(_data);
        ret += b.len + sizeof(b);
    } break;
    case Array:
    {
        const auto &a = *std::get<Array>(_data);
        for (const auto &val : a)
            ret += val.getAllocatedSize();
    } break;
    case Struct:
    {
        const auto &s = *std::get<Struct>(_data);
        for (auto &[name, val] : s) {
            ret += name.size();
            ret += val.getAllocatedSize();
        }
    } break;
    case Reference: ret += std::get<Reference>(_data)->arg().getAllocatedSize(); break;
    default:        break;
    }
    return ret;
}

std::string AmArg::print() const
{
    string s;
    switch (_data.index()) {
    case Undef: return "";
    case Int:
    {
        const auto &i = std::get<Int>(_data);
        return i < 0 ? "-" + long2str(abs(i)) : long2str(i);
    }
    case LongLong: return longlong2str(std::get<LongLong>(_data));
    case Bool:     return std::get<Bool>(_data) ? "true" : "false";
    case Double:
    {
        const auto &d = std::get<Double>(_data);
        if (d == std::numeric_limits<double>::infinity())
            return "\"inf\"";
        return double2str(d);
    }
    case CStr:    return "'" + string(std::get<CStr>(_data)) + "'";
    case AObject: return "<Object>";
    case ADynInv: return "<DynInv>";
    case Blob:    s = "<Blob of size:" + int2str(std::get<Blob>(_data)->len) + ">"; return s;
    case Array:
        s = "[";
        for (const auto &v : *std::get<Array>(_data))
            s += print(v) + ", ";
        if (1 < s.size())
            s.resize(s.size() - 2); // strip last ", "
        s += "]";
        return s;
    case Struct:
        s = "{";
        for (const auto &[name, val] : *std::get<Struct>(_data)) {
            s += "'" + name + "': ";
            s += print(val);
            s += ", ";
        }
        if (1 < s.size())
            s.resize(s.size() - 2); // strip last ", "
        s += "}";
        return s;
    case Reference: s = print(std::get<Reference>(_data)->arg()); return s;
    default:        return "<UNKONWN TYPE>";
    }
}

const char *AmArg::t2str(int type)
{
    switch (type) {
    case AmArg::Undef:    return "Undef";
    case AmArg::Int:      return "Int";
    case AmArg::LongLong: return "LongLong";
    case AmArg::Bool:     return "Bool";
    case AmArg::Double:   return "Double";
    case AmArg::CStr:     return "CStr";
    case AmArg::AObject:  return "AObject";
    case AmArg::ADynInv:  return "ADynInv";
    case AmArg::Blob:     return "Blob";
    case AmArg::Array:    return "Array";
    case AmArg::Struct:   return "Struct";
    default:              return "unknown";
    }
}

string AmArg::print(const AmArg &a)
{
    return a.print();
}

size_t AmArg::size() const
{
    if (Array == _data.index())
        return std::get<Array>(_data)->size();

    if (Struct == _data.index())
        return std::get<Struct>(_data)->size();

    throw TypeMismatchException();
}

void AmArg::push(const AmArg &a)
{
    assertArray();
    std::get<Array>(_data)->push_back(a);
}

void AmArg::push(const string &key, const AmArg &val)
{
    assertStruct();
    (*std::get<Struct>(_data))[key] = val;
    INC_AMARGSIZE(strlen(key.c_str()));
}

void AmArg::pop(AmArg &a)
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (!arr.size()) {
        if (a.getType() == AmArg::Undef)
            return;
        a = AmArg();
        return;
    }
    a = arr.front();
    arr.erase(arr.begin());
}

void AmArg::pop_back(AmArg &a)
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (!arr.size()) {
        if (a.getType() == AmArg::Undef)
            return;
        a = AmArg();
        return;
    }
    a = arr.back();
    arr.pop_back();
}

void AmArg::pop_back()
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (!arr.size())
        return;
    arr.pop_back();
}

void AmArg::erase(size_t idx)
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (idx >= arr.size())
        throw OutOfBoundsException();
    arr.erase(arr.begin() + idx);
}

void AmArg::concat(const AmArg &a)
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (a.getType() == Array) {
        for (size_t i = 0; i < a.size(); i++)
            arr.push_back(a[i]);
    } else {
        arr.push_back(a);
    }
}

AmArg &AmArg::back()
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (!arr.size())
        throw OutOfBoundsException();

    return arr.back();
}

AmArg &AmArg::back() const
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (!arr.size())
        throw OutOfBoundsException();

    return arr.back();
}

AmArg &AmArg::get(size_t idx)
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (idx >= arr.size())
        throw OutOfBoundsException();

    return arr[idx];
}

AmArg &AmArg::get(size_t idx) const
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (idx >= arr.size())
        throw OutOfBoundsException();

    return arr[idx];
}

AmArg &AmArg::operator[](size_t idx)
{
    assertArray(idx + 1);
    return (*std::get<Array>(_data))[idx];
}

AmArg &AmArg::operator[](int idx)
{
    if (idx < 0)
        throw OutOfBoundsException();
    assertArray(idx + 1);
    return (*std::get<Array>(_data))[idx];
}

AmArg &AmArg::operator[](unsigned int idx)
{
    assertArray(idx + 1);
    return (*std::get<Array>(_data))[idx];
}

AmArg &AmArg::operator[](size_t idx) const
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (idx >= arr.size())
        throw OutOfBoundsException();

    return arr[idx];
}

AmArg &AmArg::operator[](int idx) const
{
    if (idx < 0)
        throw OutOfBoundsException();
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if ((size_t)idx >= arr.size())
        throw OutOfBoundsException();

    return arr[idx];
}

AmArg &AmArg::operator[](unsigned int idx) const
{
    assertArray();
    auto &arr = *std::get<Array>(_data);
    if (idx >= arr.size())
        throw OutOfBoundsException();

    return arr[idx];
}

AmArg &AmArg::operator[](const std::string &key)
{
    assertStruct();
    INC_IF_AMARGSIZE(key.c_str());

    return (*std::get<Struct>(_data))[key];
}

AmArg &AmArg::operator[](const std::string &key) const
{
    assertStruct();
    INC_IF_AMARGSIZE(key.c_str());

    return (*std::get<Struct>(_data))[key];
}

AmArg &AmArg::operator[](const char *key)
{
    assertStruct();
    INC_IF_AMARGSIZE(key);

    return (*std::get<Struct>(_data))[key];
}

AmArg &AmArg::operator[](const char *key) const
{
    assertStruct();
    INC_IF_AMARGSIZE(key);

    return (*std::get<Struct>(_data))[key];
}

bool AmArg::hasMember(const char *name) const
{
    if (_data.index() != Struct) [[unlikely]]
        return false;
    auto const &s = *std::get<Struct>(_data);
    return _data.index() == Struct && s.find(name) != s.end();
}

bool AmArg::hasMember(const string &name) const
{
    if (_data.index() != Struct) [[unlikely]]
        return false;
    auto const &s = *std::get<Struct>(_data);
    return _data.index() == Struct && s.find(name) != s.end();
}

std::vector<std::string> AmArg::enumerateKeys() const
{
    assertStruct();
    auto const              &s = *std::get<Struct>(_data);
    std::vector<std::string> res;
    for (auto it = s.begin(); it != s.end(); ++it)
        res.push_back(it->first);
    return res;
}

AmArg::ValueStruct::const_iterator AmArg::begin() const
{
    assertStruct();
    return std::get<Struct>(_data)->begin();
}

AmArg::ValueStruct::const_iterator AmArg::end() const
{
    assertStruct();
    return std::get<Struct>(_data)->end();
}

void AmArg::erase(const char *name)
{
    assertStruct();
    DEC_IF_AMARGSIZE(name);
    std::get<Struct>(_data)->erase(name);
}

void AmArg::erase(const std::string &name)
{
    assertStruct();
    DEC_IF_AMARGSIZE(name.c_str());
    std::get<Struct>(_data)->erase(name);
}

void AmArg::assertArrayFmt(const char *format) const
{
    string got;
    try {
        size_t fmt_len = strlen(format);
        for (size_t i = 0; i < fmt_len; i++) {
            switch (format[i]) {
            case 'i':
                get(i).assertType(Int);
                got += 'i';
                break;
            case 'l':
                get(i).assertType(LongLong);
                got += 'l';
                break;
            case 't':
                get(i).assertType(Bool);
                got += 't';
                break;
            case 'f':
                get(i).assertType(Double);
                got += 'f';
                break;
            case 's':
                get(i).assertType(CStr);
                got += 's';
                break;
            case 'o':
                get(i).assertType(AObject);
                got += 'o';
                break;
            case 'd':
                get(i).assertType(ADynInv);
                got += 'd';
                break;
            case 'a':
                get(i).assertType(Array);
                got += 'a';
                break;
            case 'b':
                get(i).assertType(Blob);
                got += 'b';
                break;
            case 'u':
                get(i).assertType(Struct);
                got += 'u';
                break;
            default:
                got += '?';
                ERROR("ignoring unknown format type '%c'", format[i]);
                break;
            }
        }
    } catch (...) {
        ERROR("parameter mismatch: expected '%s', got '%s...'", format, got.c_str());
        throw;
    }
}

#define VECTOR_GETTER(type, name, getter)                                                                              \
    std::vector<type> AmArg::name() const                                                                              \
    {                                                                                                                  \
        std::vector<type> res;                                                                                         \
        for (size_t i = 0; i < size(); i++)                                                                            \
            res.push_back(get(i).getter());                                                                            \
        return res;                                                                                                    \
    }

VECTOR_GETTER(string, asStringVector, asCStr)
VECTOR_GETTER(int, asIntVector, asInt)
VECTOR_GETTER(bool, asBoolVector, asBool)
VECTOR_GETTER(double, asDoubleVector, asDouble)
VECTOR_GETTER(AmObject *, asAmObjectVector, asObject)

#undef VECTOR_GETTER

std::vector<ArgBlob> AmArg::asArgBlobVector() const
{
    std::vector<ArgBlob> res;
    for (size_t i = 0; i < size(); i++)
        res.push_back(*get(i).asBlob());
    return res;
}

void PrintTo(const AmArg &arg, std::ostream *os)
{
    *os << arg.print();
}

AmArg &AmArg::assign_struct(std::initializer_list<std::pair<const std::string, AmArg>> l)
{
    invalidate();
    assertStruct();
    auto &s = *std::get<Struct>(_data);
    for (const auto &it : l) {
        s.emplace(it.first, it.second);
    }
    INC_AMARGSTRUCT_SIZE(&s);
    return *this;
}

bool operator==(const AmArg &lhs, const AmArg &rhs)
{
    if (lhs.getType() != rhs.getType())
        return false;

    switch (lhs.getType()) {
    case AmArg::CStr:   return !strcmp(std::get<AmArg::CStr>(lhs._data), std::get<AmArg::CStr>(rhs._data));
    case AmArg::Array:  return *std::get<AmArg::Array>(lhs._data) == *std::get<AmArg::Array>(rhs._data);
    case AmArg::Struct: return *std::get<AmArg::Struct>(lhs._data) == *std::get<AmArg::Struct>(rhs._data);
    case AmArg::Blob:
    {
        const auto &lblob = *std::get<AmArg::Blob>(lhs._data);
        const auto &rblob = *std::get<AmArg::Blob>(rhs._data);
        return (lblob.len == rblob.len) && !memcmp(lblob.data, rblob.data, lblob.len);
    }
    default: return lhs._data == rhs._data;
    }
}

int arg2int(const AmArg &a)
{
    if (isArgInt(a))
        return a.asInt();
    if (isArgLongLong(a))
        return a.asLongLong();
    if (isArgDouble(a))
        return a.asDouble();
    if (isArgBool(a))
        return a.asBool();
    if (isArgCStr(a)) {
        int res;
        if (!str2int(a.asCStr(), res)) {
            throw std::string("can't convert arg to int: " + string(a.asCStr()));
        }
        return res;
    }
    throw std::string("can't convert arg to int");
}

string arg2str(const AmArg &a)
{
    switch (a.getType()) {
    case AmArg::Undef:    return "";
    case AmArg::CStr:     return a.asCStr();
    case AmArg::Int:      return int2str(a.asInt());
    case AmArg::LongLong: return longlong2str(a.asLongLong());
    case AmArg::Double:   return double2str(a.asDouble());
    case AmArg::Bool:     return int2str(a.asBool());
    default:              throw std::string("can't convert arg to string");
    }
}
