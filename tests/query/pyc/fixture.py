# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
"""Source of the .pyc fixtures of the xxsymbols PYC provider test.

Compiled by make_oracle.py with every CPython release under test; the code is
never run. It covers module code, nested functions, a class with methods, a
lambda, comprehensions, a closure, a decorator, a multi-line statement, an
async function and a generator.
"""
import functools

LIMIT = 10


def trace(function):
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        return function(*args, **kwargs)
    return wrapper


def outer(value):
    def inner(step):
        return value + step
    total = 0
    for i in range(LIMIT):
        total += inner(i)
    return total


def counter():
    count = 0

    def increment():
        nonlocal count
        count += 1
        return count
    return increment


class Shape:
    sides = 0

    def __init__(self, name):
        self.name = name

    @trace
    def area(self, scale=1):
        return self.sides * scale

    @staticmethod
    def kind():
        return "shape"

    class Nested:
        def method(self):
            return [x * 2 for x in range(3)]


square = lambda x: x * x  # noqa: E731

squares = [n * n for n in range(LIMIT) if n % 2]

table = {key: value
         for key, value in zip("abc",
                               range(3))}


def multi_line(a,
               b,
               c):
    result = (a +
              b *
              c)
    if (result > 0 and
            a < b):
        return sorted([result,
                       a,
                       b],
                      key=lambda item: -item)
    return result


async def fetch(source):
    async with source as stream:
        data = await stream.read()
    return data


def generate(limit):
    total = sum(x for x in range(limit))
    yield total
    try:
        yield 1 / limit
    except ZeroDivisionError:
        yield None
