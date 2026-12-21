/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.TesterSupport;

public class TestHttp2Sni extends Http2TestBase {

    @Test
    public void testAuthorityUsesDefaultSslHostConfig() throws Exception {
        doTestAuthority("localhost", true, true);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfig() throws Exception {
        doTestAuthority("foobar", true, false);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfigUpperCase() throws Exception {
        doTestAuthority("FooBar", true, false);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfigTrailingDot() throws Exception {
        doTestAuthority("foobar.", true, false);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfigStrictSniDisabled() throws Exception {
        doTestAuthority("foobar", false, true);
    }


    private void doTestAuthority(String authority, boolean strictSni, boolean expectSuccess)
            throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        Http2Protocol http2Protocol = new UpgradableHttp2Protocol();
        http2Protocol.setReadTimeout(2000);
        http2Protocol.setKeepAliveTimeout(5000);
        http2Protocol.setWriteTimeout(2000);
        connector.addUpgradeProtocol(http2Protocol);
        TesterSupport.initSsl(tomcat);
        if (!strictSni) {
            Assert.assertTrue(connector.setProperty("strictSni", "false"));
        }

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        if (connector.getProtocolHandlerClassName().contains("Apr")) {
            certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_KEY_PEM).getAbsolutePath());
        } else {
            certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_JKS).getAbsolutePath());
            certificate.setCertificateKeystorePassword(TesterSupport.JKS_PASS);
        }
        sslHostConfig.setHostName("foobar");
        connector.addSslHostConfig(sslHostConfig);

        configureAndStartWebApplication();
        openClientConnection(true);
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        List<Header> headers = new ArrayList<>(4);
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "https"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", authority + ":" + getPort()));

        buildGetRequest(frameHeader, headersPayload, null, headers, 3);
        writeFrame(frameHeader, headersPayload);

        if (expectSuccess) {
            readSimpleGetResponse();
            Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
        } else {
            handleGoAwayResponse(1, Http2Error.COMPRESSION_ERROR);
        }
    }


    private static class UpgradableHttp2Protocol extends Http2Protocol {
        @Override
        public String getHttpUpgradeName(boolean isSSLEnabled) {
            return "h2c";
        }
    }
}
