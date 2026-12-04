/* SPDX-License-Identifier: MIT */
struct SessionFixture { int number; struct SessionFixture *next; } session_fixture;
int session_fixture_value(void) { return session_fixture.number; }
