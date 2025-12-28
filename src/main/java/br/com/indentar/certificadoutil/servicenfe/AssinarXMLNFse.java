package br.com.indentar.certificadoutil.servicenfe;

import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;

import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;


import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

/**
 * Assinatura dos XMLs do Projeto NF-e, CC-e e DPEC Envio do Lote NF-e;
 * Cancelamento da NF-e; Inutilização da NF-e; Envio do Lote de Eventos - CC-e;
 * Envio do DPEC;
 *
 * @author Maciel Gon�alves
 *
 */
public final class AssinarXMLNFse extends AssinarXML {

    /**
     *Construtor de objeto AssinarXMLNFse
     * @param keyStore keystore de certificado
     * @param alias alias de certificado digital
     * @param senha senha do certificado digital
     */
    public AssinarXMLNFse(KeyStore keyStore, String alias, String senha) {
        super(keyStore, alias, senha);
    }

    /**
     * Assinatura do XML de NfseEnvio A1.
     *
     * @param xml que será assinado
     * @return XML assinado.
     * @throws Exception
     */
    public String assinaNfseEnvio(String xml) throws Exception {
        return assinar(xml, "InfDeclaracaoPrestacaoServico", "Rps");
    }

    /**
     * Assinatura do XML NfseEnv
     *
     * @param xml XML que será assinado.
     * @return
     * @throws Exception
     */
    public String assinaCancNfseEnv(String xml) throws Exception {
        return assinar(xml, "InfPedidoCancelamento", "Pedido");
    }

    /**
     * Assinar default
     *
     * @param xml XML que será assinado
     * @param tag Tag do pai do elemento que contém o node ID
     * @param tagPaiSignature Tag Pai do elemento Signature
     * @return
     * @throws Exception
     */
    public String assinar(String xml, String tag, String tagPaiSignature) throws Exception {
        Document document = documentFactory(xml);

        XMLSignatureFactory signatureFactory = XMLSignatureFactory
                .getInstance("DOM");
        ArrayList<Transform> transformList = signatureFactory(signatureFactory);
        loadCertificates(signatureFactory);

        NodeList elements = document.getElementsByTagName(tag);
        org.w3c.dom.Element el = (org.w3c.dom.Element) elements.item(0);
        el.setIdAttribute("Id", true);
        String id = el.getAttribute("Id");

        Reference ref = signatureFactory.newReference("#" + id,
                signatureFactory.newDigestMethod(DigestMethod.SHA1, null),
                transformList, null, null);

        SignedInfo si = signatureFactory.newSignedInfo(signatureFactory
                .newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE,
                        (C14NMethodParameterSpec) null), signatureFactory
                .newSignatureMethod(SignatureMethod.RSA_SHA1, null),
                Collections.singletonList(ref));

        XMLSignature signature = signatureFactory.newXMLSignature(si, keyInfo);

        DOMSignContext dsc = new DOMSignContext(privateKey, document.getElementsByTagName(tagPaiSignature).item(0));
        signature.sign(dsc);

        return outputXML(document);
    }

    public String assinar2(String xml, String tag, String tagPaiSignature) throws Exception {
        Document document = documentFactory(xml);

        XMLSignatureFactory signatureFactory = XMLSignatureFactory
                .getInstance("DOM");
        ArrayList<Transform> transformList = signatureFactory(signatureFactory);
        loadCertificates(signatureFactory);

        NodeList elements = document.getElementsByTagName(tag);
        org.w3c.dom.Element el = (org.w3c.dom.Element) elements.item(0);
   
        String id = el.getAttribute("Id");

        Reference ref = signatureFactory.newReference("#"+id,
                signatureFactory.newDigestMethod(DigestMethod.SHA1, null),
                transformList, null, null);

        SignedInfo si = signatureFactory.newSignedInfo(signatureFactory
                .newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE,
                        (C14NMethodParameterSpec) null), signatureFactory
                .newSignatureMethod(SignatureMethod.RSA_SHA1, null),
                Collections.singletonList(ref));
        XMLSignature signature = signatureFactory.newXMLSignature(si, keyInfo);
        DOMSignContext dsc = new DOMSignContext(privateKey, document.getElementsByTagName(tagPaiSignature).item(0));
        signature.sign(dsc);
        return outputXML(document);
    }
}
