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
package org.glassfish.soteria.mechanisms.openid;

import static org.glassfish.soteria.cdi.CdiUtils.getBeanReference;

import jakarta.security.enterprise.AuthenticationException;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.security.enterprise.authentication.mechanism.http.OpenIdAuthenticationMechanismDefinition;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.glassfish.soteria.mechanisms.OpenIdAuthenticationMechanism;

/**
 * The mechanism of one {@link OpenIdAuthenticationMechanismDefinition}. It selects its definition for the current
 * request, and delegates to the {@link OpenIdAuthenticationMechanism}, which all definitions share.
 */
public class OpenIdDefinitionMechanism implements HttpAuthenticationMechanism {

    private final int index;

    public OpenIdDefinitionMechanism(int index) {
        this.index = index;
    }

    @Override
    public AuthenticationStatus validateRequest(HttpServletRequest request, HttpServletResponse response, HttpMessageContext httpMessageContext) throws AuthenticationException {
        return select().validateRequest(request, response, httpMessageContext);
    }

    @Override
    public AuthenticationStatus secureResponse(HttpServletRequest request, HttpServletResponse response, HttpMessageContext httpMessageContext) throws AuthenticationException {
        return select().secureResponse(request, response, httpMessageContext);
    }

    @Override
    public void cleanSubject(HttpServletRequest request, HttpServletResponse response, HttpMessageContext httpMessageContext) {
        select().cleanSubject(request, response, httpMessageContext);
    }

    private OpenIdAuthenticationMechanism select() {
        getBeanReference(OpenIdDefinitionSelection.class).select(index);
        return getBeanReference(OpenIdAuthenticationMechanism.class);
    }
}
