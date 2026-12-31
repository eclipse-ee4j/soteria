/*
 * Copyright (c) 2026 Contributors to the Eclipse Foundation.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0, which is available at
 * http://www.eclipse.org/legal/epl-2.0.
 *
 * This Source Code may also be made available under the following Secondary
 * Licenses when the conditions for such availability set forth in the
 * Eclipse Public License v. 2.0 are satisfied: GNU General Public License,
 * version 2 with the GNU Classpath Exception, which is available at
 * https://www.gnu.org/software/classpath/license.html.
 *
 * SPDX-License-Identifier: EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0
 */
package org.glassfish.soteria.servlet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class CookieHandlerTest {

    private static final String NAME = "__Secure-JREMEMBERMEID";
    private static final String CONTEXT_PATH = "/app";

    @Test
    public void removedCookieHasSameAttributesAsSavedCookie() {
        for (boolean flag : new boolean[] { true, false }) {
            List<Cookie> cookies = new ArrayList<>();
            HttpServletRequest request = proxy(HttpServletRequest.class, null);
            HttpServletResponse response = proxy(HttpServletResponse.class, cookies);

            CookieHandler.saveCookie(request, response, NAME, "token", 60, flag, !flag);
            CookieHandler.removeCookie(request, response, NAME, flag, !flag);

            Cookie saved = cookies.get(0);
            Cookie removed = cookies.get(1);
            assertEquals(0, removed.getMaxAge());
            assertEquals(NAME, removed.getName());
            assertEquals(CONTEXT_PATH, removed.getPath());
            assertEquals(saved.getPath(), removed.getPath());
            assertEquals(flag, removed.getSecure());
            assertEquals(!flag, removed.isHttpOnly());
            assertTrue(saved.getMaxAge() > 0);
        }
    }

    /**
     * Returns a request at the context path, or a response which adds its cookies to the given list.
     */
    private static <T> T proxy(Class<T> type, List<Cookie> cookies) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, (proxy, method, args) -> {
            switch (method.getName()) {
                case "getContextPath": return CONTEXT_PATH;
                case "addCookie": cookies.add((Cookie) args[0]); return null;
                default: throw new UnsupportedOperationException(method.getName());
            }
        }));
    }

}
