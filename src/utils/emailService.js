/**
 * DAITRA Transactional Email Service
 * Integrates Brevo SMTP Transactional API to send order emails.
 * Supports:
 * 1. sendOrderAlertEmail(order) - alerts the shop owner of a new capture.
 * 2. sendCustomerConfirmationEmail(order) - sends a confirmation receipt to the shopper.
 */

// Email is sent only through the server endpoint (/api/send-email), which holds
// the Brevo API key server-side. No email secret is embedded in the frontend.

/**
 * Sends a notification email alert to the store owner
 */
export async function sendOrderAlertEmail(order) {
  // First, attempt to send through the secure serverless backend endpoint
  try {
    console.log('Attempting secure backend email dispatch for Owner alert...');
    const backendResponse = await fetch('/api/send-email', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        order: order,
        recipientType: 'owner'
      })
    });

    if (backendResponse.status !== 404) {
      const data = await backendResponse.json();
      console.log('Backend email endpoint response (Owner Alert):', data);
      if (backendResponse.ok) {
        return { success: true, messageId: data.messageId, source: 'backend' };
      } else {
        return { success: false, error: data.error || 'Serverless email failed' };
      }
    }
    console.log('Backend endpoint returned 404. Falling back to direct client-side SMTP dispatch...');
  } catch (backendError) {
    console.warn('Backend endpoint unreachable, falling back to client-side SMTP dispatch:', backendError);
  }

  return { success: false, error: 'Email backend unavailable. Please try again later.' };
}

/**
 * Sends a confirmation receipt email to the customer
 */
export async function sendCustomerConfirmationEmail(order) {
  if (!order.customerInfo.email) {
    console.warn('Skipping customer confirmation email: Customer email is missing.');
    return { success: false, error: 'Customer email missing.' };
  }

  // First, attempt to send through the secure serverless backend endpoint
  try {
    console.log(`Attempting secure backend email dispatch for Customer confirmation to ${order.customerInfo.email}...`);
    const backendResponse = await fetch('/api/send-email', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        order: order,
        recipientType: 'customer',
        recipientEmail: order.customerInfo.email
      })
    });

    if (backendResponse.status !== 404) {
      const data = await backendResponse.json();
      console.log('Backend email endpoint response (Customer Conf):', data);
      if (backendResponse.ok) {
        return { success: true, messageId: data.messageId, source: 'backend' };
      } else {
        return { success: false, error: data.error || 'Serverless email failed' };
      }
    }
    console.log('Backend endpoint returned 404. Falling back to direct client-side SMTP dispatch...');
  } catch (backendError) {
    console.warn('Backend endpoint unreachable, falling back to client-side SMTP dispatch:', backendError);
  }

  return { success: false, error: 'Email backend unavailable. Please try again later.' };
}
