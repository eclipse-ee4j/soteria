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

import java.util.List;

import jakarta.security.enterprise.authentication.mechanism.http.OpenIdAuthenticationMechanismDefinition;

/**
 * The {@link OpenIdAuthenticationMechanismDefinition}s of the application, in the order in which they were found. A
 * definition is identified by its index in this list.
 */
public class OpenIdDefinitions {

    private final List<OpenIdAuthenticationMechanismDefinition> definitions;

    public OpenIdDefinitions(List<OpenIdAuthenticationMechanismDefinition> definitions) {
        this.definitions = List.copyOf(definitions);
    }

    public OpenIdAuthenticationMechanismDefinition get(int index) {
        return definitions.get(index);
    }

    public int size() {
        return definitions.size();
    }
}
