// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

/** One claim verdict: confirmed | refuted | partial | untestable-here. */
record R(String verdict, String measured, String notes) {
    static R confirmed(String measured, String notes) { return new R("confirmed", measured, notes); }
    static R refuted(String measured, String notes) { return new R("refuted", measured, notes); }
    static R partial(String measured, String notes) { return new R("partial", measured, notes); }
    static R untestable(String measured, String notes) { return new R("untestable-here", measured, notes); }
}
