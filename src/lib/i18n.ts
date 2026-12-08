import type { LangCode } from "../types/scam";

export interface TranslationPack {
  headline: string;
  subline: string;
  placeholder: string;
  inputLabel: string;
  paste: string;
  uploadScreenshot: string;
  readingScreenshot: string;
  pastedFeedback: string;
  clipboardDenied: string;
  clearAriaLabel: string;
  maskNote: string;
  maskedCountNote: (count: number) => string;
  checkBtn: string;
  checkingBtn: string;
  samplesLabel: string;
  sampleLabels: {
    kyc: string;
    upi: string;
    delivery: string;
  };
  urgent: string;
  privacy: string;
  footerNav: {
    report: string;
    trends: string;
    library: string;
    account: string;
    moderator: string;
  };
  emptyError: string;
  riskBadges: {
    high: string;
    medium: string;
    low: string;
  };
  resultSections: {
    redFlags: string;
    nextSteps: string;
    observed: string;
    highlightedTitle: string;
    communityReported: (count: number) => string;
    privacyApplied: string;
    aiFallbackNote: string;
    checkAnother: string;
    lostMoneyCta: string;
    shareResult: string;
    sharedSuccess: string;
    reportScam: string;
    wasWrong: string;
    wrongPlaceholder: string;
    sendFeedback: string;
    feedbackSent: string;
  };
  artifactKinds: {
    url: string;
    upi: string;
    phone: string;
    urgency: string;
  };
  urgentGuide: {
    title: string;
    subtitle: string;
    callLabel: string;
    callAction: string;
    copyNumber: string;
    copied: string;
    portalLabel: string;
    portalAction: string;
    chakshuLabel: string;
    chakshuAction: string;
    stepsTitle: string;
    steps: Array<{ title: string; detail: string }>;
    draftTitle: string;
    draftCopyAction: string;
    draftTemplate: string;
    checklistTitle: string;
    checklist: string[];
    closeLabel: string;
  };
}

export const SAMPLE_MESSAGES: Record<"kyc" | "upi" | "delivery", string> = {
  kyc: "Dear customer, your bank KYC is suspended today. Update immediately at http://bit.ly/3xKycVerify or call 98XXXXXX12 to avoid account block.",
  upi: "Collect request of ₹4,500 from refund-help@okaxis. Enter your UPI PIN to receive your cashback.",
  delivery:
    "India Post: Your parcel could not be delivered due to incomplete address. Update address & pay ₹15 at http://indpost-track.in/pay",
};

export const I18N: Record<LangCode, TranslationPack> = {
  en: {
    headline: "Check before you click, pay, or reply.",
    subline: "Paste a suspicious SMS, WhatsApp message, link, or UPI ID.",
    placeholder: "Paste message, link, or UPI ID here...",
    inputLabel: "Suspicious message, link, or UPI ID",
    paste: "Paste",
    uploadScreenshot: "Screenshot",
    readingScreenshot: "Reading...",
    pastedFeedback: "Pasted from clipboard.",
    clipboardDenied: "Tap inside the box and paste manually.",
    clearAriaLabel: "Clear text",
    maskNote: "OTPs & numbers hidden",
    maskedCountNote: (count) =>
      `${count} sensitive ${count === 1 ? "number" : "numbers"} hidden`,
    checkBtn: "Check message",
    checkingBtn: "Checking message...",
    samplesLabel: "Try:",
    sampleLabels: {
      kyc: "KYC SMS",
      upi: "UPI request",
      delivery: "Delivery link",
    },
    urgent: "Already lost money? Get urgent steps",
    privacy: "No login needed · Raw messages are never stored",
    footerNav: {
      report: "Report",
      trends: "Trends",
      library: "Library & Quiz",
      account: "Sign in",
      moderator: "Moderator",
    },
    emptyError: "Paste a message or tap a sample above to check.",
    riskBadges: {
      high: "High risk",
      medium: "Medium risk",
      low: "No clear warning signs found",
    },
    resultSections: {
      redFlags: "Why this looks risky",
      nextSteps: "What to do next",
      observed: "Detected in message",
      highlightedTitle: "Warning phrases noticed",
      communityReported: (count) =>
        `Reported by users: mentioned in ${count} reviewed ${count === 1 ? "report" : "reports"}`,
      privacyApplied: "Sensitive OTPs & phone numbers were masked before checking.",
      aiFallbackNote: "AI explainer unavailable — showing rule engine & link check results.",
      checkAnother: "Check another message",
      lostMoneyCta: "Already clicked or paid? Call 1930 now",
      shareResult: "Share card",
      sharedSuccess: "Result card downloaded",
      reportScam: "Report scam",
      wasWrong: "Was this wrong?",
      wrongPlaceholder: "Briefly explain why this check seemed wrong or submit a dispute...",
      sendFeedback: "Submit feedback",
      feedbackSent: "Thank you — feedback recorded.",
    },
    artifactKinds: {
      url: "Link",
      upi: "UPI ID",
      phone: "Number",
      urgency: "Pressure",
    },
    urgentGuide: {
      title: "Urgent steps if you lost money",
      subtitle:
        "Act within the first 1–2 hours (Golden Hour) to give banks the best chance to freeze stolen funds.",
      callLabel: "National Cyber Crime Helpline (24×7)",
      callAction: "Call 1930",
      copyNumber: "Copy 1930",
      copied: "Copied",
      portalLabel: "Official Government Reporting Portal",
      portalAction: "Open cybercrime.gov.in",
      chakshuLabel: "No money lost yet? Report suspicious call/SMS/WhatsApp",
      chakshuAction: "Chakshu on Sanchar Saathi",
      stepsTitle: "Follow these 4 steps immediately",
      steps: [
        {
          title: "1. Dial 1930 right away",
          detail:
            "Report the unauthorized transaction with exact time, amount, and UTR/transaction reference so the Cyber Crime cell can alert receiving banks.",
        },
        {
          title: "2. Freeze your bank account, card, or UPI",
          detail:
            "Use your official bank app or verified bank helpline to temporarily block debit/credit cards, net banking, and UPI IDs.",
        },
        {
          title: "3. File a complaint on cybercrime.gov.in",
          detail:
            "Submit screenshots and transaction details online under 'Report Cyber Crime' and save your acknowledgement number.",
        },
        {
          title: "4. Beware of 'refund agent' follow-ups",
          detail:
            "No bank or police official will ask for an OTP, UPI PIN, or remote screen-sharing app (AnyDesk, TeamViewer) to reverse a transaction.",
        },
      ],
      draftTitle: "Complaint draft you can copy",
      draftCopyAction: "Copy complaint draft",
      draftTemplate:
        "Subject: Unauthorized Financial Cyber Fraud Complaint\n\nI am reporting an unauthorized transaction / scam attempt.\n- Date & Time: [DD/MM/YYYY, HH:MM]\n- Amount Lost: ₹[Amount]\n- UTR / Reference ID: [12-digit UTR]\n- Bank / UPI App Used: [Your Bank / App]\n- Suspected Link / UPI / Number: [Paste masked detail]\n\nI have not shared my authorization willingly and request an immediate lien/hold on the beneficiary account.",
      checklistTitle: "Keep these details ready before calling 1930",
      checklist: [
        "12-digit UTR / UPI transaction reference number",
        "Exact debited amount, date, and time",
        "Bank name and last 4 digits of your account or card",
        "Scammer's phone number, UPI ID, or link screenshot",
      ],
      closeLabel: "Back to checker",
    },
  },
  hi: {
    headline: "क्लिक, भुगतान या जवाब देने से पहले जांचें।",
    subline: "कोई भी संदिग्ध SMS, WhatsApp संदेश, लिंक या UPI ID यहाँ पेस्ट करें।",
    placeholder: "संदेश, लिंक या UPI ID यहाँ पेस्ट करें...",
    inputLabel: "संदेश, लिंक या UPI ID",
    paste: "पेस्ट करें",
    uploadScreenshot: "स्क्रीनशॉट",
    readingScreenshot: "पढ़ रहे हैं...",
    pastedFeedback: "क्लिपबोर्ड से पेस्ट किया गया।",
    clipboardDenied: "बॉक्स में टैप करके मैन्युअल रूप से पेस्ट करें।",
    clearAriaLabel: "टेक्स्ट साफ़ करें",
    maskNote: "OTP और नंबर छिपाए जाते हैं",
    maskedCountNote: (count) => `${count} संवेदनशील नंबर छिपाए गए`,
    checkBtn: "संदेश जांचें",
    checkingBtn: "जांच हो रही है...",
    samplesLabel: "उदाहरण:",
    sampleLabels: {
      kyc: "KYC SMS",
      upi: "UPI अनुरोध",
      delivery: "डिलीवरी लिंक",
    },
    urgent: "पैसे कट गए हैं? तुरंत मदद के कदम देखें",
    privacy: "लॉगिन की ज़रूरत नहीं · आपका संदेश सेव नहीं होता",
    footerNav: {
      report: "रिपोर्ट करें",
      trends: "ट्रेंड्स",
      library: "लाइब्रेरी और क्विज़",
      account: "साइन इन",
      moderator: "मॉडरेटर",
    },
    emptyError: "जांचने के लिए कोई संदेश पेस्ट करें या ऊपर से उदाहरण चुनें।",
    riskBadges: {
      high: "उच्च जोखिम",
      medium: "मध्यम जोखिम",
      low: "खतरे का कोई स्पष्ट संकेत नहीं मिला",
    },
    resultSections: {
      redFlags: "खतरे के संकेत",
      nextSteps: "अब क्या करें",
      observed: "संदेश में क्या मिला",
      highlightedTitle: "संदिग्ध वाक्यांश",
      communityReported: (count) =>
        `उपयोगकर्ताओं द्वारा रिपोर्ट किया गया: ${count} समीक्षित रिपोर्ट में शामिल`,
      privacyApplied: "जांच से पहले संवेदनशील OTP और फोन नंबर छिपा दिए गए।",
      aiFallbackNote: "AI सेवा उपलब्ध नहीं है — नियम और लिंक जांच के परिणाम दिखाए जा रहे हैं।",
      checkAnother: "दूसरा संदेश जांचें",
      lostMoneyCta: "पैसे कट चुके हैं? अभी 1930 पर कॉल करें",
      shareResult: "कार्ड शेयर करें",
      sharedSuccess: "परिणाम कार्ड डाउनलोड हो गया",
      reportScam: "रिपोर्ट करें",
      wasWrong: "क्या यह गलत था?",
      wrongPlaceholder: "संक्षेप में बताएं कि यह जांच गलत क्यों लगी...",
      sendFeedback: "फीडबैक भेजें",
      feedbackSent: "धन्यवाद — आपका फीडबैक दर्ज हो गया।",
    },
    artifactKinds: {
      url: "लिंक",
      upi: "UPI ID",
      phone: "नंबर",
      urgency: "दबाव",
    },
    urgentGuide: {
      title: "पैसे कट जाने पर तुरंत उठाएं ये कदम",
      subtitle:
        "पहले 1–2 घंटे (गोल्डन आवर) में रिपोर्ट करने से बैंक द्वारा पैसे होल्ड करने की संभावना सबसे अधिक होती है।",
      callLabel: "राष्ट्रीय साइबर क्राइम हेल्पलाइन (24×7)",
      callAction: "1930 पर कॉल करें",
      copyNumber: "1930 कॉपी करें",
      copied: "कॉपी हो गया",
      portalLabel: "आधिकारिक सरकारी रिपोर्टिंग पोर्टल",
      portalAction: "cybercrime.gov.in खोलें",
      chakshuLabel: "पैसे नहीं कटे हैं? संदिग्ध कॉल/SMS/WhatsApp की रिपोर्ट करें",
      chakshuAction: "संचार साथी (चक्षु)",
      stepsTitle: "तुरंत इन 4 चरणों का पालन करें",
      steps: [
        {
          title: "1. तुरंत 1930 डायल करें",
          detail:
            "ट्रांज़ैक्शन की रकम, समय और UTR/रेफरेंस नंबर बताएं ताकि साइबर सेल संबंधित बैंक को अलर्ट भेज सके।",
        },
        {
          title: "2. अपना बैंक अकाउंट, कार्ड या UPI फ्रीज़ करें",
          detail:
            "अपने आधिकारिक बैंक ऐप या वेरिफाइड कस्टमर केयर से डेबिट/क्रेडिट कार्ड और UPI तुरंत ब्लॉक करवाएं।",
        },
        {
          title: "3. cybercrime.gov.in पर शिकायत दर्ज करें",
          detail:
            "स्क्रीनशॉट और पेमेंट विवरण के साथ ऑनलाइन शिकायत दर्ज करें और पावती नंबर संभालकर रखें।",
        },
        {
          title: "4. 'रिफंड एजेंट' के झांसे से बचें",
          detail:
            "कोई भी बैंक या पुलिस अधिकारी पैसे वापस करने के लिए OTP, UPI PIN या स्क्रीन-शेयरिंग ऐप नहीं मांगता।",
        },
      ],
      draftTitle: "शिकायत का ड्राफ्ट (कॉपी करें)",
      draftCopyAction: "ड्राफ्ट कॉपी करें",
      draftTemplate:
        "विषय: अनधिकृत वित्तीय साइबर धोखाधड़ी की शिकायत\n\nमैं एक अनधिकृत लेनदेन / धोखाधड़ी के प्रयास की रिपोर्ट कर रहा/रही हूँ:\n- दिनांक और समय: [DD/MM/YYYY, HH:MM]\n- कटी हुई राशि: ₹[राशि]\n- UTR / रेफरेंस नंबर: [12 अंकों का UTR]\n- बैंक / UPI ऐप: [आपका बैंक]\n- संदिग्ध लिंक / UPI / नंबर: [विवरण]\n\nकृपया प्राप्तकर्ता खाते पर तुरंत होल्ड/लीन लगाने की कार्रवाई करें।",
      checklistTitle: "1930 पर कॉल करने से पहले यह जानकारी तैयार रखें",
      checklist: [
        "12 अंकों का UTR / UPI ट्रांज़ैक्शन रेफरेंस नंबर",
        "कटी हुई सटीक राशि, तारीख और समय",
        "बैंक का नाम और अकाउंट/कार्ड के अंतिम 4 अंक",
        "ठग का फोन नंबर, UPI ID या लिंक का स्क्रीनशॉट",
      ],
      closeLabel: "जांच पर वापस जाएं",
    },
  },
  mr: {
    headline: "क्लिक, पेमेंट किंवा उत्तर देण्यापूर्वी तपासा.",
    subline: "संशयास्पद SMS, WhatsApp मेसेज, लिंक किंवा UPI ID येथे पेस्ट करा.",
    placeholder: "मेसेज, लिंक किंवा UPI ID येथे पेस्ट करा...",
    inputLabel: "संशयास्पद मेसेज, लिंक किंवा UPI ID",
    paste: "पेस्ट करा",
    uploadScreenshot: "स्क्रीनशॉट",
    readingScreenshot: "वाचत आहे...",
    pastedFeedback: "क्लिपबोर्डवरून पेस्ट केले.",
    clipboardDenied: "बॉक्समध्ये टॅप करून स्वतः पेस्ट करा.",
    clearAriaLabel: "मजकूर पुसा",
    maskNote: "OTP आणि नंबर लपवले जातात",
    maskedCountNote: (count) => `${count} संवेदनशील नंबर लपवले गेले`,
    checkBtn: "मेसेज तपासा",
    checkingBtn: "तपासणी सुरू आहे...",
    samplesLabel: "नमुना:",
    sampleLabels: {
      kyc: "KYC SMS",
      upi: "UPI विनंती",
      delivery: "डिलिव्हरी लिंक",
    },
    urgent: "पैसे गेले आहेत का? तातडीचे उपाय पहा",
    privacy: "लॉगिनची गरज नाही · तुमचा मेसेज साठवला जात नाही",
    footerNav: {
      report: "तक्रार करा",
      trends: "ट्रेंड्स",
      library: "माहिती व क्विझ",
      account: "साइन इन",
      moderator: "मॉडरेटर",
    },
    emptyError: "तपासण्यासाठी मेसेज पेस्ट करा किंवा वरील नमुना निवडा.",
    riskBadges: {
      high: "अत्यंत धोकादायक",
      medium: "मध्यम धोका",
      low: "धोक्याची कोणतीही स्पष्ट चिन्हे आढळली नाहीत",
    },
    resultSections: {
      redFlags: "धोक्याची चिन्हे",
      nextSteps: "पुढे काय करावे",
      observed: "मेसेजमध्ये आढळलेले घटक",
      highlightedTitle: "संशयास्पद वाक्ये",
      communityReported: (count) =>
        `वापरकर्त्यांनी कळवले: ${count} तपासलेल्या तक्रारींमध्ये आढळले`,
      privacyApplied: "तपासणीपूर्वी संवेदनशील OTP आणि फोन नंबर लपवले गेले.",
      aiFallbackNote: "AI सेवा उपलब्ध नाही — नियम आणि लिंक तपासणीचे निकाल दाखवले आहेत.",
      checkAnother: "दुसरा मेसेज तपासा",
      lostMoneyCta: "आधीच पैसे गेले आहेत? आत्ताच 1930 वर कॉल करा",
      shareResult: "कार्ड शेअर करा",
      sharedSuccess: "निकाल कार्ड डाउनलोड झाले",
      reportScam: "तक्रार नोंदवा",
      wasWrong: "हे चुकीचे वाटले का?",
      wrongPlaceholder: "ही तपासणी चुकीची का वाटली ते थोडक्यात लिहा...",
      sendFeedback: "अभिप्राय पाठवा",
      feedbackSent: "धन्यवाद — तुमचा अभिप्राय नोंदवला गेला.",
    },
    artifactKinds: {
      url: "लिंक",
      upi: "UPI ID",
      phone: "नंबर",
      urgency: "दबाव",
    },
    urgentGuide: {
      title: "पैसे गेल्यास तातडीने हे उपाय करा",
      subtitle:
        "पहिल्या १–२ तासांत (गोल्डन अवर) तक्रार केल्यास बँकेला गेलेले पैसे रोखण्याची सर्वाधिक संधी असते.",
      callLabel: "राष्ट्रीय सायबर क्राइम हेल्पलाइन (24×7)",
      callAction: "1930 वर कॉल करा",
      copyNumber: "1930 कॉपी करा",
      copied: "कॉपी झाले",
      portalLabel: "अधिकृत सरकारी तक्रार पोर्टल",
      portalAction: "cybercrime.gov.in उघडा",
      chakshuLabel: "पैसे गेले नाहीत? संशयास्पद कॉल/SMS/WhatsApp ची तक्रार करा",
      chakshuAction: "संचार साथी (चक्षु)",
      stepsTitle: "ताबडतोब हे ४ टप्पे पूर्ण करा",
      steps: [
        {
          title: "१. ताबडतोब 1930 डायल करा",
          detail:
            "व्यवहाराची रक्कम, वेळ आणि UTR/ट्रान्झॅक्शन रेफरन्स नंबर सांगा जेणेकरून सायबर सेल बँकेला तात्काळ कळवेल.",
        },
        {
          title: "२. तुमचे बँक खाते, कार्ड किंवा UPI ब्लॉक करा",
          detail:
            "तुमच्या अधिकृत बँक अ‍ॅपद्वारे किंवा बँकेच्या अधिकृत हेल्पलाइनवर कॉल करून कार्ड आणि UPI तात्पुरते बंद करा.",
        },
        {
          title: "३. cybercrime.gov.in वर तक्रार नोंदवा",
          detail:
            "स्क्रीनशॉट आणि व्यवहाराच्या तपशीलांसह ऑनलाइन तक्रार करा आणि पावती क्रमांक जतन करून ठेवा.",
        },
        {
          title: "४. 'रिफंड एजंट'च्या फसवणुकीपासून सावध रहा",
          detail:
            "कोणतीही बँक किंवा पोलीस अधिकारी पैसे परत करण्यासाठी OTP, UPI PIN किंवा स्क्रीन-शेअरिंग अ‍ॅप मागत नाही.",
        },
      ],
      draftTitle: "तक्रारीचा मसुदा (कॉपी करा)",
      draftCopyAction: "मसुदा कॉपी करा",
      draftTemplate:
        "विषय: अनधिकृत सायबर आर्थिक फसवणुकीची तक्रार\n\nमी एका अनधिकृत व्यवहाराची / फसवणुकीच्या प्रयत्नाची तक्रार नोंदवत आहे:\n- तारीख व वेळ: [DD/MM/YYYY, HH:MM]\n- गेलेली रक्कम: ₹[रक्कम]\n- UTR / रेफरन्स क्रमांक: [१२ अंकी UTR]\n- बँक / UPI अ‍ॅप: [तुमची बँक]\n- संशयास्पद लिंक / UPI / नंबर: [तपशील]\n\nकृपया संबंधित खात्यावरील रक्कम तात्काळ होल्ड करण्याची कार्यवाही करावी.",
      checklistTitle: "1930 वर कॉल करण्यापूर्वी ही माहिती जवळ ठेवा",
      checklist: [
        "१२ अंकी UTR / UPI ट्रान्झॅक्शन रेफरन्स नंबर",
        "कपात झालेली नेमकी रक्कम, तारीख आणि वेळ",
        "बँकेचे नाव आणि खाते किंवा कार्डचे शेवटचे ४ अंक",
        "फसवणूक करणाऱ्याचा फोन नंबर, UPI ID किंवा लिंकचा स्क्रीनशॉट",
      ],
      closeLabel: "तपासणीकडे परत जा",
    },
  },
};
