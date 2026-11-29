/* AWOMÉ catalogue. Sample products and policies live here. Real products, photos and contact details are now managed in the Admin page (your-site/admin).
   To add a real product: copy the TEMPLATE block below into the products list, fill it in,
   upload the photo files next to this file, and save. Set showSamples to false when your real
   products are ready, and the sample products disappear.

   TEMPLATE (copy, remove the // marks, fill in):
   {
     sku: "AW-001", name: "Product name", cat: "Loafers",          // cat must be one of the 7 categories
     price: 32000, salePrice: 0,                                    // salePrice optional (0 = no discount)
     desc: "One honest sentence about the product.",
     colors: ["Black", "Brown"], sizes: [40, 41, 42, 43],          // leave sizes empty [] for bags/accessories
     images: ["aw-001-front.webp", "aw-001-side.webp"],             // files you uploaded, main photo first
     collections: ["city"],    // campus | city | corporate | outside | everywhere
     isNew: true, best: false, stock: true, published: true
   },
   Categories: Sneakers, Loafers, Casual Shoes, Formal Shoes, Sandals & Slides, Bags, Accessories
*/
window.AWOME = {
  showSamples: true,
  site: {
    phone: "09127274881",
    email: "",
    insta: "",
    imgs: { hero: "hero.webp" }
  },
  products: [
    /* ===== SAMPLE PRODUCTS (for testing only) ===== */
    {sku:"SAMPLE-01",sample:true,cat:"Sneakers",name:"Court Runner Sneaker",price:28000,color:"#171717",bg:"#E6DDCC",collections:["campus"],isNew:true,best:true,colors:["Black","Ivory"],desc:"A clean everyday sneaker with a minimal profile."},
    {sku:"SAMPLE-02",sample:true,cat:"Sneakers",name:"Terrace Low Sneaker",price:24500,color:"#B9A58A",bg:"#EFE8DB",collections:["city"],isNew:true,colors:["Sand"],desc:"A relaxed low-top for off-duty days."},
    {sku:"SAMPLE-03",sample:true,cat:"Loafers",name:"Penny Loafer",price:32000,color:"#604535",bg:"#E6DDCC",collections:["corporate"],best:true,colors:["Espresso","Black"],desc:"A versatile loafer that moves from class to evening."},
    {sku:"SAMPLE-04",sample:true,cat:"Loafers",name:"Tassel Loafer",price:34500,color:"#171717",bg:"#DCCFBA",collections:["outside"],isNew:true,colors:["Black"],desc:"A sharper loafer for after-hours plans."},
    {sku:"SAMPLE-05",sample:true,cat:"Casual Shoes",name:"Suede Derby",price:29000,color:"#8a7355",bg:"#EFE8DB",collections:["corporate"],colors:["Tan"],desc:"Smart casual comfort with a soft finish."},
    {sku:"SAMPLE-06",sample:true,cat:"Formal Shoes",name:"Cap-Toe Oxford",price:38000,color:"#171717",bg:"#DCCFBA",collections:["corporate"],best:true,colors:["Black"],desc:"A formal shoe for meetings and occasions."},
    {sku:"SAMPLE-07",sample:true,cat:"Sandals & Slides",name:"Leather Slide",price:12500,color:"#604535",bg:"#EFE8DB",collections:["city"],best:true,colors:["Espresso"],desc:"An easy slide for warm days."},
    {sku:"SAMPLE-08",sample:true,cat:"Bags",name:"Everyday Tote",price:26000,color:"#604535",bg:"#E6DDCC",collections:["campus"],isNew:true,colors:["Espresso"],desc:"A structured tote for daily essentials."},
    {sku:"SAMPLE-09",sample:true,cat:"Accessories",name:"Round Shades",price:9000,color:"#171717",bg:"#DCCFBA",collections:["outside"],isNew:true,colors:["Black"],desc:"A statement finishing piece."},
    {sku:"SAMPLE-10",sample:true,cat:"Casual Shoes",name:"Chukka Boot",price:36000,color:"#604535",bg:"#EFE8DB",collections:["everywhere"],colors:["Espresso"],desc:"A boot with a clean, modern silhouette."}
    /* ===== REAL PRODUCTS GO BELOW (add a comma after the last sample) ===== */
  ],
  policies: [
    {title:"How do I order?", body:"Add pieces to your bag, enter your name and WhatsApp number, and send the order. It opens WhatsApp with your order ready to send. We reply to confirm availability, delivery and payment details."},
    {title:"Is my order confirmed when I send it?", body:"No. Sending an order is a request. An order is only confirmed once AWOMÉ replies to confirm availability, delivery and payment on WhatsApp."},
    {title:"Delivery", body:"We arrange delivery with you on WhatsApp. The delivery charge depends on your location and is confirmed before you pay. It is not included in the item prices shown on the site."},
    {title:"Payment", body:"We give you payment instructions on WhatsApp after confirming your order. Your order is processed once we have verified your payment."},
    {title:"Returns and exchanges", body:"If there is a problem with your order, message us on WhatsApp as soon as you receive it. We handle returns and exchanges case by case and agree the next steps with you."},
    {title:"Size guide", body:"Measure your foot in the evening, standing on paper. Mark the heel and the longest toe, then measure the distance. Sizes can differ between styles, so message us with your measurement if you are unsure. Between two sizes, most people choose the larger one."},
    {title:"Privacy", body:"We collect only what you give us: your name, WhatsApp number and delivery location when you place an order, and your name and email if you join our list. Orders are sent to us through WhatsApp and a copy is kept so we can process them. We also keep anonymous visit statistics (such as which pages are viewed and where visitors come from) to improve the site. Your bag is saved on your own device. We do not sell your information. To stop receiving updates, message us on WhatsApp and we will remove you."},
    {title:"Terms", body:"Prices are in Nigerian naira and exclude delivery. Availability, final price, delivery and payment are confirmed by AWOMÉ on WhatsApp before an order is accepted. We may decline or cancel an order that cannot be fulfilled."}
  ]
};
