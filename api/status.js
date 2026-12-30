export default function handler(req,res){
 res.setHeader('Cache-Control','no-store');
 res.status(200).json({
  app:'alhloo-chat',
  version:'2-firestore',
  stage:'realtime-messaging',
  backendReady:true,
  backend:'Firebase (Auth + Firestore), project alhloo1100',
  loginMethods:{
   google:{availableInUi:true,configured:true},
   phone:{availableInUi:true,configured:false}
  },
  features:{
   phoneVerification:false,
   userAccounts:true,
   userSearch:true,
   contactsMatching:false,
   realtimeMessaging:true,
   groupChats:false,
   mediaMessages:false,
   voiceMessages:false,
   pushNotifications:false,
   endToEndEncryption:false
  },
  note:'Firestore is integrated in the client code. It works once the project owner creates the Firestore database and publishes firestore.rules in the Firebase Console; until then the UI shows an Arabic notice and demo preview still works.',
  message:'Google sign-in, user profiles, user search, and 1-to-1 realtime messaging via Firestore are integrated.'
 });
}
