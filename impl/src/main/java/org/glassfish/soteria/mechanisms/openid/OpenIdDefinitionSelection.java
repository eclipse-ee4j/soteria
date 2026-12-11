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

import jakarta.enterprise.context.RequestScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.security.enterprise.authentication.mechanism.http.OpenIdAuthenticationMechanismDefinition;

import org.glassfish.soteria.mechanisms.openid.domain.OpenIdContextImpl;

/**
 * The {@link OpenIdAuthenticationMechanismDefinition} which applies to the current request. This is the definition of
 * the mechanism which is invoked during the request, or else the definition which authenticated the caller of the
 * current session, or else the first definition.
 */
@RequestScoped
public class OpenIdDefinitionSelection {

    private static final int DEFAULT_INDEX = 0;

    @Inject
    private OpenIdDefinitions definitions;

    @Inject
    private Instance<OpenIdContextImpl> context;

    private Integer index;

    public void select(int index) {
        this.index = index;
    }

    public int getIndex() {
        if (index != null) {
            return index;
        }

        if (definitions.size() > 1) {
            var authenticatedIndex = context.get().getDefinitionIndex();

            if (authenticatedIndex != null) {
                return authenticatedIndex;
            }
        }

        return DEFAULT_INDEX;
    }

    public OpenIdAuthenticationMechanismDefinition getDefinition() {
        return definitions.get(getIndex());
    }
}
