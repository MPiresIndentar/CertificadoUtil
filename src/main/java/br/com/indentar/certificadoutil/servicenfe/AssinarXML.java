package br.com.indentar.certificadoutil.servicenfe;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerConfigurationException;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Assinatura dos XMLs do Projeto NF-e, CC-e e DPEC Envio do Lote NF-e;
 * Cancelamento da NF-e; Inutilização da NF-e; Envio do Lote de Eventos - CC-e;
 * Envio do DPEC;
 *
 * @author Maciel Gon�alves
 *
 */
public class AssinarXML {

    protected PrivateKey privateKey;
    protected KeyInfo keyInfo;
    private final KeyStore keyStore;
    private final String alias;
    private final String senha;
    private String assinatura;

    public AssinarXML(KeyStore keyStore, String alias, String senha) {
        this.keyStore = keyStore;
        this.alias = alias;
        this.senha = senha;
    }

    public String getAssinatura() {
        return assinatura;
    }

    protected void loadCertificates(XMLSignatureFactory signatureFactory) throws Exception {
        if (keyStore != null) {
            KeyStore.PrivateKeyEntry pkEntry = null;
            if (keyStore.isKeyEntry(alias)) {
                char[] pin = (senha == null ? "" : senha).toCharArray();
                pkEntry = (KeyStore.PrivateKeyEntry) keyStore.getEntry(alias,
                        new KeyStore.PasswordProtection(pin));
                privateKey = pkEntry.getPrivateKey();
                X509Certificate cert = (X509Certificate) pkEntry.getCertificate();

                KeyInfoFactory keyInfoFactory = signatureFactory.getKeyInfoFactory();
                List<X509Certificate> x509Content = new ArrayList<>();

                x509Content.add(cert);
                X509Data x509Data = keyInfoFactory.newX509Data(x509Content);
                keyInfo = keyInfoFactory.newKeyInfo(Collections.singletonList(x509Data));
            } else {
                throw new Exception("Alias do certificado inválido.");
            }
        } else {
            throw new Exception("Informa��es do Certificado inv�lidas.");
        }
    }

    /**
     * Cria array list de transform
     *
     * @param signatureFactory
     * @return
     * @throws NoSuchAlgorithmException
     * @throws InvalidAlgorithmParameterException
     */
    protected ArrayList<Transform> signatureFactory(XMLSignatureFactory signatureFactory)
            throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
        ArrayList<Transform> transformList = new ArrayList<>();
        TransformParameterSpec tps = null;
        Transform envelopedTransform = signatureFactory.newTransform(
                Transform.ENVELOPED, tps);
        Transform c14NTransform = signatureFactory.newTransform(
                "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", tps);

        transformList.add(envelopedTransform);
        transformList.add(c14NTransform);
        return transformList;
    }

    protected Document documentFactory(String xml) throws SAXException,
            IOException, ParserConfigurationException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        ByteArrayInputStream byteArrayInputStream = new ByteArrayInputStream(xml.getBytes("UTF-8"));
        return factory.newDocumentBuilder().parse(byteArrayInputStream);
//        DocumentBuilderFactory docBuilderFactory = DocumentBuilderFactory.newInstance();
//        Document doc = docBuilderFactory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
//        return doc;
    }

    protected String outputXML(Document doc) throws TransformerException, UnsupportedEncodingException {
        ByteArrayOutputStream os = new ByteArrayOutputStream();
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer trans = tf.newTransformer();
        trans.transform(new DOMSource(doc), new StreamResult(os));
        String xml = os.toString("UTF-8");
        if ((xml != null) && (!"".equals(xml))) {
            xml = xml.replaceAll("\\r\\n", "");
            xml = xml.replaceAll(" standalone=\"no\"", "");
        }
        capturaTagAssinatura(doc);
        return xml;
    }

    protected String capturaTagAssinatura(Document doc) throws TransformerConfigurationException, TransformerException, UnsupportedEncodingException {
        NodeList elementsByTagNameNS = doc.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
        if (elementsByTagNameNS.getLength() > 0) {
            Node item = elementsByTagNameNS.item(0);
            ByteArrayOutputStream os = new ByteArrayOutputStream();
            TransformerFactory tf = TransformerFactory.newInstance();
            Transformer trans = tf.newTransformer();
            trans.transform(new DOMSource(item), new StreamResult(os));
            assinatura = os.toString("UTF-8");
            if ((assinatura != null) && (!"".equals(assinatura))) {
                assinatura = assinatura.replaceAll("\\r\\n", "");
                assinatura = assinatura.replaceAll(" standalone=\"no\"", "");
                assinatura = assinatura.replaceAll(" standalone=\"no\"", "");
                assinatura = assinatura.replaceAll("\\<\\?xml(.+?)\\?\\>", "").trim();
            }
            return assinatura;
        }
        return assinatura;
    }

}
