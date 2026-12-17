/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.sling.auth.core.spi;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;

import org.apache.sling.auth.core.AuthenticationSupport;
import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@RunWith(Parameterized.class)
@SuppressWarnings("deprecation")
public class DefaultAuthenticationFeedbackHandlerRedirectTest {

    @Parameterized.Parameters(name = "jakarta={0}")
    public static Collection<Object[]> servletApis() {
        return Arrays.asList(new Object[][] {{false}, {true}});
    }

    private final boolean jakarta;

    public DefaultAuthenticationFeedbackHandlerRedirectTest(final boolean jakarta) {
        this.jakarta = jakarta;
    }

    @Test
    public void test_request_uri_redirect() throws Exception {
        for (String parameter : new String[] {"true", "TrUe", ""}) {
            assertRedirect(parameter, "/content/page", "", "/content/page");
            assertRedirect(parameter, "/ctx/content/page", "/ctx", "/ctx/content/page");
            assertRedirect(parameter, "/ctx", "/ctx", "/ctx");
        }
    }

    @Test
    public void test_encoded_request_uri_redirect() throws Exception {
        for (String parameter : new String[] {"true", ""}) {
            assertRedirect(parameter, "/content/my%20page", "", "/content/my%20page");
            assertRedirect(parameter, "/ctx/content/my%20page", "/ctx", "/ctx/content/my%20page");
        }
    }

    @Test
    public void test_invalid_request_uri_redirect() throws Exception {
        for (String parameter : new String[] {"true", ""}) {
            for (String uri : new String[] {
                "//example.invalid/path",
                "/\\example.invalid/path",
                "/content\r\nFORGED-ENTRY",
                "/content//page",
                "/content/../page",
                "/content/./page"
            }) {
                assertRedirect(parameter, uri, "", "/");
                assertRedirect(parameter, "/ctx" + uri, "/ctx", "/");
            }
        }
    }

    @Test
    public void test_explicit_redirect() throws Exception {
        assertRedirect("/content/target", "/content/page", "", "/content/target");
        assertRedirect("/content/target", "/ctx/content/page", "/ctx", "/ctx/content/target");
        assertRedirect("target", "/content/page", "", "/content/target");
        assertRedirect("target", "/ctx/content/page", "/ctx", "/ctx/content/target");
        assertRedirect("//example.invalid/path", "/content/page", "", "/");
        assertRedirect("https://example.invalid/path", "/content/page", "", "/");
    }

    @Test
    public void test_invalid_redirect_log_is_sanitized() throws Exception {
        final String log = captureRedirectLog("/invalid\r\nFORGED-ENTRY", "/", null);

        Assert.assertTrue(
                log,
                log.contains(
                        handlerLogPrefix()
                                + "handleRedirect: Redirect target '/invalid\\r\\nFORGED-ENTRY' is invalid, redirecting to '/'"));
        Assert.assertFalse(log, log.contains("/invalid\r\nFORGED-ENTRY"));
    }

    @Test
    public void test_redirect_failure_is_logged() throws Exception {
        for (Exception failure :
                new Exception[] {new IOException("redirect failed"), new IllegalStateException("response committed")}) {
            final String log = captureRedirectLog("/content/target", "/content/target", failure);

            Assert.assertTrue(
                    log,
                    log.contains(
                            handlerLogPrefix()
                                    + "handleRedirect: Failed to send redirect to /content/target, aborting request without redirect"));
            Assert.assertTrue(log, log.contains(failure.getClass().getName() + ": " + failure.getMessage()));
        }
    }

    @Test
    public void test_invalid_redirect_failure_logs_sanitized_target() throws Exception {
        final String log = captureRedirectLog("/invalid\r\nFORGED-ENTRY", "/", new IOException("redirect failed"));

        Assert.assertTrue(
                log,
                log.contains(
                        handlerLogPrefix()
                                + "handleRedirect: Redirect target '/invalid\\r\\nFORGED-ENTRY' is invalid, redirecting to '/'"));
        Assert.assertTrue(
                log,
                log.contains(handlerLogPrefix()
                        + "handleRedirect: Failed to send redirect to /, aborting request without redirect"));
        Assert.assertTrue(log, log.contains("java.io.IOException: redirect failed"));
        Assert.assertFalse(log, log.contains("/invalid\r\nFORGED-ENTRY"));
    }

    private String handlerLogPrefix() {
        return "ERROR "
                + (jakarta
                                ? DefaultJakartaAuthenticationFeedbackHandler.class
                                : DefaultAuthenticationFeedbackHandler.class)
                        .getName()
                + " - ";
    }

    private String captureRedirectLog(final String parameter, final String expected, final Exception failure)
            throws Exception {
        final PrintStream originalError = System.err;
        final ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (PrintStream error = new PrintStream(output, true, StandardCharsets.UTF_8)) {
            System.setErr(error);
            assertRedirect(parameter, "/content/page", "", expected, failure);
        } finally {
            System.setErr(originalError);
        }
        return output.toString(StandardCharsets.UTF_8);
    }

    private void assertRedirect(
            final String parameter, final String uri, final String contextPath, final String expected)
            throws Exception {
        assertRedirect(parameter, uri, contextPath, expected, null);
    }

    private void assertRedirect(
            final String parameter,
            final String uri,
            final String contextPath,
            final String expected,
            final Exception failure)
            throws Exception {
        if (jakarta) {
            final jakarta.servlet.http.HttpServletRequest request = mock(jakarta.servlet.http.HttpServletRequest.class);
            final jakarta.servlet.http.HttpServletResponse response =
                    mock(jakarta.servlet.http.HttpServletResponse.class);
            when(request.getParameter(AuthenticationSupport.REDIRECT_PARAMETER)).thenReturn(parameter);
            when(request.getRequestURI()).thenReturn(uri);
            when(request.getContextPath()).thenReturn(contextPath);
            if (failure != null) {
                doThrow(failure).when(response).sendRedirect(expected);
            }

            Assert.assertTrue(DefaultJakartaAuthenticationFeedbackHandler.handleRedirect(request, response));
            verify(response).sendRedirect(expected);
        } else {
            final javax.servlet.http.HttpServletRequest request = mock(javax.servlet.http.HttpServletRequest.class);
            final javax.servlet.http.HttpServletResponse response = mock(javax.servlet.http.HttpServletResponse.class);
            when(request.getParameter(AuthenticationSupport.REDIRECT_PARAMETER)).thenReturn(parameter);
            when(request.getRequestURI()).thenReturn(uri);
            when(request.getContextPath()).thenReturn(contextPath);
            if (failure != null) {
                doThrow(failure).when(response).sendRedirect(expected);
            }

            Assert.assertTrue(DefaultAuthenticationFeedbackHandler.handleRedirect(request, response));
            verify(response).sendRedirect(expected);
        }
    }
}
