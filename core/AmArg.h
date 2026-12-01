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

#pragma once

#include <assert.h>
#include <string.h>
#include <stdlib.h>

#include <vector>
#include <string>
#include <map>
#include <initializer_list>
#include <variant>

#include "atomic_types.h"

/** base for Objects as @see AmArg parameter, not owned by AmArg (!) */
class AmObject {
  public:
    AmObject() {}
    virtual ~AmObject() {}
};

struct ArgBlob {
    void *data;
    int   len;

    ArgBlob();
    ArgBlob(const ArgBlob &a);
    ArgBlob(const void *_data, int _len);
    ~ArgBlob();
};

class AmDynInvoke;

/** \brief variable type argument for DynInvoke APIs */
class AmArg : public AmObject {
    friend bool json2arg(std::istream &input, AmArg &res);
    friend bool operator==(const AmArg &lhs, const AmArg &rhs);

  public:
    struct OutOfBoundsException {
        OutOfBoundsException() {}
    };

    struct TypeMismatchException {
        TypeMismatchException() {}
    };

    enum Type {
        Undef = 0,
        Int,
        LongLong,
        Bool,
        Double,
        CStr,
        AObject, // pointer to an object not owned by AmArg
        ADynInv, // pointer to a AmDynInvoke (useful for call backs)
        Blob,
        Array,
        Struct,
        Reference
    };

    typedef std::map<std::string, AmArg> ValueStruct;

  private:
    typedef std::vector<AmArg> ValueArray;

    struct ValueRef : public atomic_ref_cnt {
        AmObject *arg_ptr;

        ValueRef()                 = delete;
        ValueRef(const ValueRef &) = delete;
        ValueRef(AmObject *arg);

        void on_destroy();

        AmArg &arg() const;
    };

    // clang-format off
    std::variant<
        std::monostate, // Undef
        long int,
        long long int,
        bool,
        double,
        char *,
        AmObject *,
        AmDynInvoke *,
        ArgBlob *,
        ValueArray *,
        ValueStruct *,
        ValueRef *>
    _data;
    // clang-format on

    void invalidate();

  public:
    AmArg();
    AmArg(const AmArg &v);
    AmArg(const int &v);
    AmArg(const long int &v);
    AmArg(const unsigned int &v);
    AmArg(const long unsigned int &v);
    AmArg(const long long int &v);
    AmArg(const bool &v);
    AmArg(const double &v);
    AmArg(const char *v);
    AmArg(const std::string &v);
    AmArg(const ArgBlob v);
    AmArg(AmObject *v, bool reference = false);
    AmArg(AmDynInvoke *v);

    // convenience constructors
    AmArg(const std::vector<std::string> &v);
    AmArg(const std::vector<int> &v);
    AmArg(const std::vector<double> &v);
    AmArg(const std::map<std::string, std::string> &v);
    AmArg(const std::map<std::string, AmArg> &v);

    template <typename... Args> AmArg &assign_array(Args &&...args)
    {
        invalidate();
        assertArray();
        auto &arr = *std::get<Array>(_data);
        (arr.emplace_back(std::forward<Args>(args)), ...);
        return *this;
    }

    template <typename T> AmArg &assign_array(std::initializer_list<T> l)
    {
        invalidate();
        assertArray();
        auto &arr = *std::get<Array>(_data);
        for (const auto &it : l) {
            arr.emplace_back(it);
        }
        return *this;
    }

    template <typename T>
    AmArg(std::initializer_list<T> l)
        : AmArg()
    {
        assign_array(l);
    }

    AmArg &assign_struct(std::initializer_list<std::pair<const std::string, AmArg>> l);
    AmArg(std::initializer_list<std::pair<const std::string, AmArg>> l)
        : AmArg()
    {
        assign_struct(l);
    }

    AmArg &operator=(const AmArg &rhs);

    ~AmArg();

    void clear();

    void assertArray();
    void assertArray(size_t s);
    void assertArray() const;

    void assertStruct();
    void assertStruct() const;

    void assertType(Type expected_type) const;

    template <Type _type_id> bool is() const { return _data.index() == _type_id; }
    bool                          isNumber() const;

    void   setBorrowedPointer(AmObject *v);
    AmArg &getReferencedValue() const;

    int          asInt() const { return asNumber<int>(); }
    long int     asLong() const { return asNumber<long int>(); }
    long long    asLongLong() const { return asNumber<long long>(); }
    bool         asBool() const { return std::get<Bool>(_data); }
    double       asDouble() const { return std::get<Double>(_data); }
    const char  *asCStr() const { return std::get<CStr>(_data); }
    AmObject    *asObject() const { return std::get<AObject>(_data); }
    AmDynInvoke *asDynInv() const { return std::get<ADynInv>(_data); }
    ArgBlob     *asBlob() const { return std::get<Blob>(_data); }
    ValueStruct *asStruct() const { return std::get<Struct>(_data); }

    template <typename T> T asNumber() const
    {
        switch (_data.index()) {
        case Int:      return static_cast<T>(std::get<Int>(_data));
        case LongLong: return static_cast<T>(std::get<LongLong>(_data));
        case Double:   return static_cast<T>(std::get<Double>(_data));
        default:       throw TypeMismatchException();
        }
    }

    size_t getAllocatedSize() const;

    short              getType() const { return _data.index(); }
    const char        *getTypeStr() const { return t2str(_data.index()); }
    static const char *t2str(int type);

    static std::string print(const AmArg &a);
    std::string        print() const;

    // operations on arrays and structs

    size_t size() const;

    void push(const AmArg &a);
    void push(const std::string &key, const AmArg &val);
    void pop(AmArg &a);
    void pop_back(AmArg &a);
    void pop_back();
    void erase(size_t idx);

    void concat(const AmArg &a);

    /** throws OutOfBoundsException if array too small */
    AmArg &back();

    /** throws OutOfBoundsException if array too small */
    AmArg &back() const;

    /** throws OutOfBoundsException if array too small */
    AmArg &get(size_t idx);

    /** throws OutOfBoundsException if array too small */
    AmArg &get(size_t idx) const;

    /** resizes array if too small */
    AmArg &operator[](size_t idx);
    AmArg &operator[](int idx);
    AmArg &operator[](unsigned int idx);

    /** throws OutOfBoundsException if array too small */
    AmArg &operator[](size_t idx) const;
    AmArg &operator[](int idx) const;
    AmArg &operator[](unsigned int idx) const;

    AmArg &operator[](const std::string &key);
    AmArg &operator[](const std::string &key) const;
    AmArg &operator[](const char *key);
    AmArg &operator[](const char *key) const;

    /** Check for the existence of a struct member by name. */
    bool hasMember(const std::string &name) const;
    bool hasMember(const char *name) const;

    std::vector<std::string>    enumerateKeys() const;
    ValueStruct::const_iterator begin() const;
    ValueStruct::const_iterator end() const;

    /** remove struct member */
    void erase(const char *name);

    /** remove struct member */
    void erase(const std::string &name);

    /**
     * throws exception if arg array does not conform to spec
     *   i  - int
     *   l  - long long
     *   t  - bool
     *   f  - double
     *   s  - cstr
     *   o  - object
     *   d  - dyninvoke
     *   b  - blob
     *   a  - array
     *   u  - struct
     *
     *   e.g. "ssif" -> [cstr, cstr, int, double]
     */
    void assertArrayFmt(const char *format) const;

    std::vector<std::string> asStringVector() const;
    std::vector<int>         asIntVector() const;
    std::vector<bool>        asBoolVector() const;
    std::vector<double>      asDoubleVector() const;
    std::vector<AmObject *>  asAmObjectVector() const;
    std::vector<ArgBlob>     asArgBlobVector() const;
};

// gtest formatter
void PrintTo(const AmArg &arg, std::ostream *os);

bool operator==(const AmArg &lhs, const AmArg &rhs);

int         arg2int(const AmArg &a);
std::string arg2str(const AmArg &a);

// back compatiblity macro

#define define_isArg_assertArg(TYPE)                                                                                   \
    inline bool isArg##TYPE(const AmArg &a)                                                                            \
    {                                                                                                                  \
        return a.is<AmArg::TYPE>();                                                                                    \
    }                                                                                                                  \
    inline void assertArg##TYPE(const AmArg &a)                                                                        \
    {                                                                                                                  \
        a.assertType(AmArg::TYPE);                                                                                     \
    }

// clang-format off
define_isArg_assertArg(Undef)
define_isArg_assertArg(Int)
define_isArg_assertArg(LongLong)
define_isArg_assertArg(Bool)
define_isArg_assertArg(Double)
define_isArg_assertArg(CStr)
define_isArg_assertArg(AObject)
define_isArg_assertArg(ADynInv)
define_isArg_assertArg(Blob)
define_isArg_assertArg(Array)
define_isArg_assertArg(Struct)
define_isArg_assertArg(Reference)
